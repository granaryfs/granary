#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Checks gran-boot@.service with real mounts on the systemd of this machine.
#
#   usage: boot-check.sh <gran> <granary-server> [<granary-client.deb|granary-client.rpm>]
#          boot-check.sh clean-up
#
# Run it as root on a machine that you can throw away, and never on one that uses
# GranaryFS: it installs gran in /usr/bin and a package, and uses /gran,
# /var/cache/granary and /etc/granary. It refuses to start where one of its names is
# there already. It writes down the names it uses and at the end removes only those.
# "clean-up" does the same after a run that was killed, and nothing if there
# is no list. The script needs openssl, findmnt and unshare.
#
# Pass a client DEB or RPM to test the built package. With two arguments, use
# a minimal client DEB on dpkg systems and install the files by hand elsewhere.
#
# Assertions print PASS or FAIL. After the first file is made, a failed prerequisite
# stops the run and the script cleans up. The script prints "BOOT-CHECK: PASS" on success and does not reboot.
set -uo pipefail

die() { echo "boot-check: $*" >&2; exit 2; }
work=/var/lib/boot-check
# Each line is a kind and a name: package, rpm-package, unit, mount, file, folder or tree. Only root
# can write in /var/lib, so nobody else can put a name on the list.
made=/var/lib/boot-check.made
units=/etc/systemd/system
pins=()

# table: all mounts, one line for each. A failure is a line too, so that no check can
# take it for "no mount".
table() {
  local rows
  if rows=$(findmnt -rn -o TARGET,SOURCE,FSTYPE 2> /dev/null) && [ -n "$rows" ]; then
    printf '%s\n' "$rows"
  else
    echo "findmnt failed"
  fi
}
mounts() { table | grep -E "^(findmnt failed|(/gran|/var/cache/granary|$work)[/ ])"; }
# on <directory>: the lines of the table for exactly this directory, or the failure.
on() { table | awk -v target="$1" '$1 == target || $0 == "findmnt failed"'; }

# unit_gone <unit>: checks that a unit is inactive and that no link has its name.
unit_gone() {
  local properties key value links active='' file_state=unknown
  properties=$(systemctl show --all -p ActiveState -p UnitFileState "$1" 2> /dev/null) || return 1
  while IFS='=' read -r key value; do
    case $key in
      ActiveState) active=$value ;;
      UnitFileState) file_state=$value ;;
    esac
  done <<< "$properties"
  [ "$active" = inactive ] || return 1
  # Units without a file, including unknown units, have an empty UnitFileState.
  case $file_state in '' | disabled | static | indirect | masked | masked-runtime | generated | transient) ;; *) return 1 ;; esac
  # A purged template can leave dangling links that systemctl no longer reports.
  # Escape the backslashes in systemd instance names for find's name pattern.
  links=$(find -H "$units" /run/systemd/system -type l -name "${1//\\/\\\\}" -print) && [ -z "$links" ]
}

# clean_up: removes what the list names, and the list. It fails if something is left.
clean_up() {
  local kind name records rows left=0
  [ -e "$made" ] || [ -L "$made" ] || return 0
  if ! records=$(tac "$made"); then
    echo "cannot read $made" >&2
    return 1
  fi
  cd / || return 1
  while read -r kind name; do
    case $kind in
      unit)
        {
          systemctl disable "$name"
          systemctl stop "$name"
          systemctl reset-failed "$name"
        } > /dev/null 2>&1
        ;;
      mount)
        if ! rows=$(on "$name") || [ "$rows" = "findmnt failed" ]; then
          echo "$name is left: findmnt failed" >&2
          left=1
        elif [ -n "$rows" ]; then
          umount -l "$name" > /dev/null 2>&1
        fi
        ;;
    esac
  done <<< "$records"
  while read -r kind name; do
    case $kind in
      package) dpkg --purge "$name" > /dev/null 2>&1 ;;
      rpm-package) rpm -e "$name" > /dev/null 2>&1 ;;
    esac
  done <<< "$records"
  while read -r kind name; do
    case $kind in
      unit) unit_gone "$name" && continue ;;
      package)
        dpkg -s "$name" > /dev/null 2>&1
        # For a single package, status 1 means there is no package record.
        [ "$?" = 1 ] && continue
        ;;
      rpm-package)
        rows=$(rpm -qa --qf '%{NAME}\n') && [[ $'\n'$rows$'\n' != *$'\n'"$name"$'\n'* ]] && continue
        ;;
      mount) rows=$(on "$name") && [ -z "$rows" ] && continue ;;
      *) continue ;;
    esac
    echo "$name is left" >&2
    left=1
  done <<< "$records"
  if mounts; then
    echo "these mounts are left, and so is everything that $made names" >&2
    left=1
  fi
  [ "$left" = 0 ] || return 1
  while read -r kind name; do
    case $kind in
      file) rm -f -- "$name" ;;
      # Below a folder there is nothing else of this script. rmdir leaves the rest.
      folder) [ ! -d "$name" ] || rmdir -- "$name" ;;
      tree)
        case $name in
          *boot*check* | /var/cache/granary/tools) rm -rf -- "$name" ;;
          # A file or a link of the package cases, or the empty mountpoints.
          /gran) if [ -d /gran ] && [ ! -L /gran ]; then find /gran -depth -type d -exec rmdir -- {} +; else rm -f /gran; fi ;;
        esac
        ;;
      *) continue ;;
    esac
    if [ -e "$name" ] || [ -L "$name" ]; then
      echo "$name is left" >&2
      left=1
    fi
  done <<< "$records"
  systemctl daemon-reload || left=1
  while read -r kind name; do
    [ "$kind" = unit ] || continue
    systemctl reset-failed "$name" 2> /dev/null
    # An unloaded unit may reject reset-failed. Check its state and links.
    if ! unit_gone "$name"; then
      echo "$name is left" >&2
      left=1
    fi
  done <<< "$records"
  [ "$left" = 0 ] || return 1
  if ! rm -f "$made" || [ -e "$made" ] || [ -L "$made" ]; then
    echo "cannot remove $made" >&2
    return 1
  fi
}

[ "$(id -u)" = 0 ] || die "run it as root"
if [ "${1:-}" = clean-up ] && [ $# -eq 1 ]; then
  clean_up
  exit
fi
[ $# -eq 2 ] || [ $# -eq 3 ] || die "usage: $0 <gran> <granary-server> [<granary-client.deb|granary-client.rpm>], or $0 clean-up"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
gran=$(readlink -f -- "$1") server=$(readlink -f -- "$2") package=${3:+$(readlink -f -- "$3")}
format=
if [ $# -eq 3 ]; then
  [ -f "$package" ] || die "the client package cannot be read: $3"
  case "$package" in
    *.deb)
      [ "$(dpkg-deb -f "$package" Package)" = granary-client ] || die "expected a granary-client DEB"
      format=deb
      ;;
    *.rpm)
      [ "$(rpm -qp --qf '%{NAME}' "$package")" = granary-client ] || die "expected a granary-client RPM"
      format=rpm
      ;;
    *) die "expected a client DEB or RPM: $package" ;;
  esac
elif command -v dpkg-deb > /dev/null; then
  format=deb
fi
[ -d /run/systemd/system ] || die "systemd does not run here"
[ -x "$gran" ] && [ -x "$server" ] || die "gran and granary-server must be executable"
for tool in systemctl systemd-escape systemd-run journalctl findmnt unshare openssl runuser awk sed od timeout; do
  command -v "$tool" > /dev/null || die "missing tool: $tool"
done
id nobody > /dev/null 2>&1 || die "there is no user nobody"
consumer=build-with-tools.service
[ ! -e "$made" ] && [ ! -L "$made" ] ||
  die "$made is there from an earlier run, run sudo bash $(printf '%q' "$0") clean-up"
paths=(/gran /var/cache/granary /etc/granary /usr/bin/gran /usr/bin/granary-server /usr/local/bin/gran
  /usr/local/sbin/build-with-tools "$work"
  /{usr/lib,lib,etc,run}/systemd/system/{gran-boot@*,gran-mount@*,$consumer,var-cache-granary.mount,boot-check-*})
if [ -n "$package" ]; then
  paths+=(/usr/sbin/mount.gran /usr/share/bash-completion/completions/gran
    /usr/share/fish/vendor_completions.d/gran.fish /usr/share/doc/granary-client)
  case "$format" in
    deb) paths+=(/usr/share/zsh/vendor-completions/_gran) ;;
    rpm) paths+=(/usr/share/zsh/site-functions/_gran) ;;
  esac
fi
for path in "${paths[@]}"; do
  { [ -e "$path" ] || [ -L "$path" ]; } && die "$path is there already"
done
# shellcheck source=unit-lint.sh
. "$REPO_ROOT/scripts/unit-lint.sh"

version=$(systemctl --version | awk 'NR == 1 { print $2 }')
# note <kind> <name>...: writes down what comes next. The end goes backwards through the
# list, so a mount comes before the unit that has to stop first.
note() { local kind=$1; shift; printf "$kind %s\n" "$@" >> "$made" || die "cannot write $made"; }
one=one.boot-check.example/tools two=two.boot-check.example/tools
letters=$(printf 'a%.0s' {1..63})
# 226 bytes, the longest instance that gran takes. The hyphen counts as four.
long=boot-check${letters:10}.$letters.${letters:32}/${letters//a/v}
guide=$REPO_ROOT/docs/operating-a-mount.md
failed=0

# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------
say() { printf '\n== %s\n' "$*"; }
# check <what> <got> <want>: reports whether the two values match.
check() {
  if [ "$2" = "$3" ]; then echo "PASS  $1"; else
    failed=1
    printf 'FAIL  %s\n      got:  %s\n      want: %s\n' "$1" "$2" "$3"
    return 1
  fi
}
# fail <what> <why>
fail() { check "$1" "${2:-no output}" ""; }
# ok <what> <command>...: the command must succeed.
ok() {
  local what=$1 output
  shift
  if output=$("$@" 2>&1); then check "$what" yes yes; else check "$what" "exit $?: $output" "exit 0"; fi
}
# check_output <what> <want> <command>...: checks the command's status and output.
check_output() {
  local what=$1 want=$2 output
  shift 2
  if output=$("$@" 2>&1); then check "$what" "$output" "$want"; else check "$what" "exit $?: $output" "exit 0"; fi
}
# holds <what> <text> <part>: the text must contain the part, which must not be empty.
holds() {
  if [ -z "$3" ]; then fail "$1" "expected text is empty"
  elif [[ $2 == *"$3"* ]]; then check "$1" yes yes
  else check "$1" "$2" "... $3 ..."
  fi
}
unit() { local name; name=$(systemd-escape -- "$1") && echo "gran-boot@$name.service"; }
prop() { local line; if line=$(systemctl show -p "$2" "$1" 2>&1); then echo "${line#"$2="}"; else echo "systemctl failed"; fi; }
state() { prop "$1" ActiveState; }
# until_true <seconds> <command>...
until_true() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do [ $SECONDS -lt $end ] || return 1; sleep 0.2; done
}
is() { [ "$(state "$1")" = "$2" ]; }
ended() { case $(state "$1") in inactive | failed) ;; *) return 1 ;; esac; }
# must_end <what> <unit>
must_end() { if ended "$2"; then check "$1" yes yes; else fail "$1" "$(systemctl status --no-pager "$2" 2>&1)"; fi; }
row() { on "/gran/$1" | sed 's|^/[^ ]* ||'; }
# look <file>: a read of a volume can block.
look() { timeout -k 5 30 cat -- "$1" 2>&1; }
readme() { look "/gran/$1/README"; }
readable() { [ "$(row "$1")" = "$1 fuse" ] && readme "$1" > /dev/null; }
as_nobody() { timeout -k 5 30 runuser -u nobody -- "$@" 2>&1; }
# log <unit>: what the unit wrote since the time in "started".
log() { journalctl -u "$1" --since "$started" -o cat --no-pager 2>&1; }
# grep -q would end too early for the program before the pipe.
logged() { log "$1" | grep -F -- "$2" > /dev/null; }
# says <what> <unit> <text>: the log must have the text. It can be a moment late, and
# systemd 219 has no "journalctl --sync".
says() { until_true 10 logged "$2" "$3"; holds "$1" "$(log "$2")" "$3"; }
# mark: later calls of log leave out what came before.
mark() { sleep 1.1; started=$(date '+%F %T'); }
# start <name>: starts the service and waits until the volume can be read.
start() {
  mark
  # systemd refuses more than five starts in ten seconds.
  systemctl reset-failed "$(unit "$1")" 2> /dev/null
  if ! systemctl start "$(unit "$1")" 2> /dev/null || ! until_true 30 readable "$1"; then
    fail "$1 can be read" "$(log "$(unit "$1")")"
  fi
}
stop() { systemctl stop "$(unit "$1")"; }
# refused <unit>: starts a service that must fail.
refused() {
  mark
  systemctl start "$1" 2> /dev/null
  until_true 60 is "$1" failed || fail "$1 fails" "$(state "$1")"
}
# drop_in <volume> <file>: writes a drop-in from stdin and reloads systemd.
drop_in() {
  local name dir
  name=$(unit "$1") || return 1
  dir=$units/$name.d
  mkdir -p "$dir" && cat > "$dir/$2" && systemctl daemon-reload
}
no_drop_ins() { rm -rf /etc/systemd/system/gran-boot@*boot*check*.service.d; systemctl daemon-reload; }
# kill_main <unit>: kills its main process. PID 0 would signal the caller's process group.
kill_main() {
  local pid
  pid=$(prop "$1" MainPID)
  if [[ $pid =~ ^[0-9]+$ ]] && [ "$pid" -gt 1 ]; then kill -9 "$pid"; else fail "$1 runs" "its main process: $pid"; fi
}
# tree <path>...: prints a sorted snapshot and fails if find or sort fails.
tree() { find "$@" -printf '%p %m %u %y %l\n' | sort; }
gone() { if [ -e "$1" ] || [ -L "$1" ]; then echo "$1 is there"; else echo gone; fi; }
# background <name> <command>: runs it as a service of its own, so that "clean-up" can
# also stop it after this script was killed.
background() {
  note unit "boot-check-$1.service"
  systemd-run --unit="boot-check-$1" sh -c "cd $work && $2" > systemd-run.log 2>&1 || die "$(cat systemd-run.log)"
}
# end <name>: kills such a service and keeps its record for clean-up.
end() {
  systemctl kill -s KILL "boot-check-$1.service"
  until_true 10 ended "boot-check-$1.service" || fail "boot-check-$1.service ends" "$(state "boot-check-$1.service")"
  systemctl reset-failed "boot-check-$1.service" 2> /dev/null
}
# block <text before it>: the first code block of the guide after a line that starts so.
block() {
  awk -v after="$1" 'found && /^```/ { if (inside) exit; inside = 1; next }
    inside { print } index($0, after) == 1 { found = 1 }' "$guide"
}
# seq_drop_in <name> <version>: installs the guide's seq.conf with this version.
seq_drop_in() {
  block "\`seq.conf\`" | sed "s/--seq 41\"/--seq $2\"/" | drop_in "$1" seq.conf
}

finish() {
  local code=$?
  trap - EXIT
  clean_up || failed=1
  if [ $code = 0 ] && [ $failed = 0 ]; then echo "BOOT-CHECK: PASS"; exit 0; fi
  echo "BOOT-CHECK: FAILED" >&2
  [ $code != 0 ] || code=1
  exit $code
}
# Reserve the list before recording anything, so another run cannot claim
# the same names. Only root can create the work directory under /var/lib.
(set -C; : > "$made") || die "cannot create $made"
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------------------------------------------------------------------------
# Two servers, three signing keys, three volumes.
# ---------------------------------------------------------------------------
echo "$(uname -r), $(systemctl --version | head -1), $("$gran" --version)"
note tree "$work"
mkdir -m 755 "$work" || die "no work directory"
cd "$work" || die "no work directory"
export HOME=$work
# certificate: a new key for the servers that start next, and its pin.
certificate() {
  openssl ecparam -name secp384r1 -genkey -noout -out key.pem 2> tls.log || die "no key: $(cat tls.log)"
  openssl req -x509 -sha384 -key key.pem -days 2 -subj /CN=localhost -extensions san -out cert.pem \
    -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[san]\nsubjectAltName=IP:127.0.0.1\n') 2> tls.log ||
    die "no certificate: $(cat tls.log)"
  pin=sha256/$(openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
    openssl dgst -sha256 -binary | openssl base64 -A)
}
certificate
# serve <index> <port>
serve() {
  : > "server-$2.log"
  background "server-$1" "GRANARY_STORE=memory: GRANARY_LISTEN=127.0.0.1:$2 RUST_LOG=info \
    GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true GRANARY_TLS_CERT=cert.pem GRANARY_TLS_KEY=key.pem \
    exec $(printf %q "$server") > server-$2.log 2>&1"
  pins[$1]=$pin
  until_true 20 grep -Fq "\"addr\":\"127.0.0.1:$2\"" "server-$2.log" || die "no server: $(cat "server-$2.log")"
}
seed() { echo "seed-$(systemd-escape -- "$1" | wc -c)-${1%%.*}"; }
hexkey() { od -An -v -tx1 "$(seed "$1").pub" | tr -d ' \n'; }
round=0
# publish <name> <port> <text>: publishes a tree with this README as the newest version.
publish() {
  local volume=${1##*/}
  round=$((round + 1))
  mkdir -p "src/$volume/bin"
  echo "$3" > "src/$volume/README"
  printf '#!/bin/sh\nid -un\n' > "src/$volume/bin/who"
  chmod 755 "src/$volume/bin/who"
  "$gran" publish "store-$round" "src/$volume" "$volume" --publish-mode legacy-server \
    --endpoint "https://127.0.0.1:$2" --pin "${pins[$2 - 18443]}" --key-seed "$(seed "$1")" --replace > publish.log 2>&1 ||
    die "publish: $(cat publish.log)"
}
# card <name> <port>: installs the card.
card() {
  (umask 022; mkdir -p "/etc/granary/volumes/${1%/*}")
  "$gran" card new "$1" --endpoint "https://127.0.0.1:$2" --pin "${pins[$2 - 18443]}" --root-key "ed25519:$(hexkey "$1")" \
    > new.card 2> card.log || die "card: $(cat card.log)"
  install -m 644 new.card "/etc/granary/volumes/$1.card" || die "cannot install the card of $1"
}
serve 0 18443
serve 1 18444
publish "$one" 18443 "one, version 1"
publish "$one" 18443 "one, version 2"
publish "$two" 18444 "two, version 1"
publish "$long" 18443 "long, version 1"

# ---------------------------------------------------------------------------
say "the file of the service"
file=$REPO_ROOT/packaging/gran-boot@.service
ok "no line gives it its own mount namespace" lint_forbidden "$file"
sed 's/^UMask=.*/&\nPrivateTmp=yes\nMountImages=x:y/' "$file" > bad.service
lint_forbidden bad.service > bad.log 2>&1
check "and the check finds such lines" "$? $(sed 's/.*: //' bad.log | tr '\n' ' ')" "1 PrivateTmp MountImages "
hardening() { sed -n '/^NoNewPrivileges=/,/^UMask=/p' "$1" | grep .; }
ok "it has protections" hardening "$file"
check "which are those of gran-mount@.service" "$(hardening "$file")" \
  "$(hardening "$REPO_ROOT/packaging/gran-mount@.service")"
check "a system call that the filter does not allow only gives an error" \
  "$(grep '^SystemCallErrorNumber=' "$file")" SystemCallErrorNumber=ENOSYS
check "%I is only in the description" "$(grep -v '^#' "$file" | grep '%I')" "Description=GranaryFS volume %I"

# ---------------------------------------------------------------------------
say "installation"
# Builds the client fixture for CI runs that supply only the two binaries.
client_deb_fixture() (
  umask 022
  mkdir -p package/DEBIAN package/usr/bin package/usr/lib/systemd/system &&
    install -m 755 "$gran" package/usr/bin/gran &&
    install -m 644 "$file" package/usr/lib/systemd/system &&
    install -m 755 "$REPO_ROOT/packaging/client-postinst" package/DEBIAN/postinst &&
    install -m 755 "$REPO_ROOT/packaging/systemd-postrm" package/DEBIAN/postrm &&
    printf 'Package: granary-client\nVersion: 1\nArchitecture: all\nMaintainer: none\nDescription: check\n' \
      > package/DEBIAN/control &&
    dpkg-deb --build package granary-client.deb
)
# newer_package: the same package with a higher version.
newer_package() (
  umask 022
  dpkg-deb -R "$package" newer && sed -i 's/^Version: .*/&+boot.check/' newer/DEBIAN/control &&
    dpkg-deb --build newer newer.deb
)
# install_unit <file>
install_unit() {
  install -m 644 "$1" $units && { ! command -v restorecon > /dev/null || restorecon "$units/${1##*/}"; }
}
base() { stat -c '%a %U %F' "$1" 2>&1; }
note tree /gran
note folder /var/cache/granary
note mount "/gran/$one" "/gran/$two" "/gran/$long"
for name in "$one" "$two" "$long"; do
  name=$(unit "$name") || die "systemd-escape failed"
  note unit "$name"
  note tree "$units/$name.d"
done
note tree "/var/cache/granary/${one%/*}" "/var/cache/granary/${two%/*}" "/var/cache/granary/${long%/*}"
if [ "$format" = deb ]; then
  for name in granary granary-client; do
    dpkg -s "$name" > /dev/null 2>&1 && die "the package $name is installed already"
  done
  if [ -z "$package" ]; then
    client_deb_fixture > package.log 2>&1 || die "$(cat package.log)"
    package=$work/granary-client.deb
  fi
  put_in() { (umask 077; dpkg -i "${1:-$package}"); }
  remove_client() { dpkg -r granary-client; }
  purge_client() { dpkg --purge granary-client; }
  note package granary-client
elif [ "$format" = rpm ]; then
  packages=$(rpm -qa --qf '%{NAME}\n') || die "could not query the RPM database"
  if grep -Eq '^(granary|granary-client)$' <<< "$packages"; then die "a GranaryFS client package is installed already"; fi
  put_in() { (umask 077; rpm -U --replacepkgs "$package"); }
  remove_client() { rpm -e granary-client; }
  note rpm-package granary-client
fi
if [ -n "$format" ]; then
  echo "a file" > /gran
  ok "the package installs with a file named /gran" put_in
  check "and leaves it alone" "$(cat /gran) $(base /var/cache/granary)" "a file 755 root directory"
  ok "it is removed" remove_client
  if [ "$format" = deb ]; then ok "it is purged" purge_client; fi
  rm /gran; rmdir /var/cache/granary
  ln -s /nowhere/boot-check /gran
  mkdir -m 711 /var/cache/granary
  ok "the package installs with a dangling link and a changed directory" put_in
  check "and leaves both alone" "$(readlink /gran) $(base /var/cache/granary)" \
    "/nowhere/boot-check 711 root directory"
  ok "it is removed" remove_client
  rm /gran; mkdir disk; ln -s $work/disk /gran; rmdir /var/cache/granary
  ok "it installs with a link to a directory" put_in
  check "leaves the link, and makes the missing directory" "$(readlink /gran) $(base /var/cache/granary)" \
    "$work/disk 755 root directory"
  ok "it is removed" remove_client
  if [ "$format" = deb ]; then ok "it is purged" purge_client; fi
  check "and the directory stays" "$(base /var/cache/granary)" "755 root directory"
  rm /gran; rmdir /var/cache/granary
  ok "it installs without any of them" put_in
else
  note file /usr/bin/gran $units/gran-boot@.service
  put_in() {
    install -m 755 "$gran" /usr/bin/gran && install_unit "$file" &&
      (umask 077; sh "$REPO_ROOT/packaging/client-postinst" configure)
  }
  echo "installing the files by hand"
  ok "the files are installed" put_in
fi
check "both directories have 0755, also with umask 077" "$(base /gran), $(base /var/cache/granary)" \
  "755 root directory, 755 root directory"
check "no instance is enabled or runs" "$(find $units -name 'gran-boot@*' -path '*.wants/*' 2>&1
  systemctl list-units --all --plain --no-legend 'gran-boot@*' 2>&1 || echo "systemctl failed")" ""

# ---------------------------------------------------------------------------
say "the start"
before=$(tree /gran /var/cache/granary) || { fail "the tree before the refused starts can be read" "tree read failed"; exit 1; }
refused "$(unit "$one")"
says "without a card, the log names the card" "$(unit "$one")" "/etc/granary/volumes/$one.card"
wrong='gran-boot@one.boot-check.example-tools.service'
note unit "$wrong"
refused "$wrong"
check "a name with a hyphen that is not escaped is refused" "$(state "$wrong")" failed
check_output "and neither makes a directory" "$before" tree /gran /var/cache/granary
systemctl reset-failed "$wrong" "$(unit "$one")"
note folder /etc/granary /etc/granary/volumes
note tree "/etc/granary/volumes/${one%/*}" "/etc/granary/volumes/${two%/*}" "/etc/granary/volumes/${long%/*}"
card "$one" 18443
card "$two" 18444
card "$long" 18443
ok "the cards are good" /usr/bin/gran check cards
# The first start as in the guide: with a trusted version, and without it only after the
# files can be read and the minimum is saved.
# saved_minimum: reads the saved minimum of the first volume.
saved_minimum() { /usr/bin/gran newest "$one" --saved-minimum 2>&1; }
seq_drop_in "$one" 1 || exit 1
if [ "$version" -ge 220 ]; then
  ok "enable --now works" systemctl enable --now "$(unit "$one")"
else
  ok "enable works" systemctl enable "$(unit "$one")"
  ok "start works" systemctl start "$(unit "$one")"
fi
until_true 30 readable "$one" || { fail "the volume can be read" "$(log "$(unit "$one")")"; exit 1; }
check_output "the first start reads the trusted version" "one, version 1" readme "$one" || exit 1
check_output "the first start saves its version as the minimum" "$one: saved minimum 1" saved_minimum || exit 1
no_drop_ins
ok "it can be restarted without the trusted version" systemctl restart "$(unit "$one")"
until_true 30 readable "$one" || fail "the volume can be read again" "$(log "$(unit "$one")")"
check_output "another user reads a file" "one, version 2" as_nobody cat "/gran/$one/README"
check "lists a directory" "$(as_nobody ls "/gran/$one" | tr '\n' ' ')" "README bin "
check "and runs a program as itself" "$(as_nobody "/gran/$one/bin/who")" nobody
options=,$(findmnt -rn -o OPTIONS "/gran/$one"),
for option in ro nosuid nodev; do holds "the mount is $option" "$options" ",$option,"; done
pid=$(prop "$(unit "$one")" MainPID)
check "gran is in the mount namespace of the host" "$(readlink "/proc/$pid/ns/mnt")" "$(readlink /proc/1/ns/mnt)"
check "Restart is off" "$(prop "$(unit "$one")" Restart)" no
start "$two"
check "a second organization has its own tools" "$(readme "$two")" "two, version 1"
check "with its own cache" "$(base "/var/cache/granary/$one"), $(base "/var/cache/granary/$two")" \
  "700 root directory, 700 root directory"
says "and its own log" "$(unit "$two")" "$two"
check "which has nothing of the first" \
  "$({ journalctl -u "$(unit "$two")" -o cat --no-pager || echo "$one"; } | grep -cF "$one")" 0
check "the longest instance has 226 bytes" "$(systemd-escape -- "$long" | tr -d '\n' | wc -c)" 226
start "$long"
check "and works" "$(readme "$long")" "long, version 1"
ok "it is stopped" stop "$long"
check "its mount is gone, the others stay" \
  "$(row "$long")$(readme "$one"), $(readme "$two")" "one, version 2, two, version 1"
holds "without the mount, another user is refused" "$(as_nobody ls "/gran/$long")" "Permission denied"

# ---------------------------------------------------------------------------
say "settings of one volume, from the guide"
publish "$one" 18443 "one, version 3"
stop "$one"
start "$one"
check "a new start shows the newest version" "$(readme "$one")" "one, version 3"
seq_drop_in "$one" 1 || exit 1
block "\`cache-size.conf\`" | drop_in "$one" cache-size.conf || exit 1
block "\`network.conf\`" | drop_in "$one" network.conf || exit 1
stop "$one"
start "$one"
check "seq.conf selects the version" "$(readme "$one")" "one, version 1"
holds "cache-size.conf reaches gran" "$(tr '\0' ' ' < "/proc/$(prop "$(unit "$one")" MainPID)/cmdline")" \
  " --seq 1 --cache-size 20GiB -- "
holds "the command is still that of the package" "$(prop "$(unit "$one")" ExecStart)" \
  "$(sed -n 's/^ExecStart=\(.*\) %i$/\1/p' "$file")"
holds "network.conf adds the network" "$(prop "$(unit "$one")" Wants)" network-online.target
no_drop_ins
check "without it, the service does not ask for the network" \
  "$(prop "$(unit "$one")" Wants | grep -oE 'network-online|systemctl failed')" ""
stop "$one"
start "$one"
check "and the newest version is back" "$(readme "$one")" "one, version 3"

# ---------------------------------------------------------------------------
say "a changed card, with the steps of the guide"
stop "$one"
check_output "the saved minimum" "$one: saved minimum 3" saved_minimum || exit 1
end server-0
certificate
serve 0 18443
publish "$one" 18443 "one, version 1"
publish "$one" 18443 "one, version 2"
publish "$one" 18443 "one, version 3"
# With no seq.conf, the new cache would mount version 4 and save its minimum.
publish "$one" 18443 "one, version 4"
card "$one" 18443
refused "$(unit "$one")"
says "the old cache is refused with the new pin" "$(unit "$one")" "incompatible cache: its marker is for another endpoint, pin set"
check "and nothing is mounted" "$(row "$one")" ""
mv -nT -- "/var/cache/granary/$one" "/var/cache/granary/$one.old"
check "the old cache has moved" "$(base "/var/cache/granary/$one.old"), $(gone "/var/cache/granary/$one")" \
  "700 root directory, gone"
seq_drop_in "$one" 3 || exit 1
start "$one"
check_output "the chosen version is mounted" "one, version 3" readme "$one" || exit 1
check_output "and the new cache has the minimum already" "$one: saved minimum 3" saved_minimum || exit 1
no_drop_ins
stop "$one"
end server-0
serve 0 18443
publish "$one" 18443 "one, version 1"
refused "$(unit "$one")"
says "a server that has only an older version is refused" "$(unit "$one")" "saved minimum of 3"
check "and not mounted" "$(row "$one")" ""
publish "$one" 18443 "one, version 2"
publish "$one" 18443 "one, version 3"
systemctl reset-failed "$(unit "$one")"

# ---------------------------------------------------------------------------
say "a service that needs the volume, from the guide"
note file /usr/local/sbin/build-with-tools $units/$consumer
note unit $consumer
block "\`/usr/local/sbin/build-with-tools\`:" |
  sed "s|example.com/tools|$one|; s|/usr/local/bin/build|$work/build|" \
    > /usr/local/sbin/build-with-tools
chmod 755 /usr/local/sbin/build-with-tools
instance=$(systemd-escape -- "$one")
block "\`/etc/systemd/system/build-with-tools.service\`:" |
  sed "s|example\.com-tools|${instance//\\/\\\\}|" > /etc/systemd/system/build-with-tools.service
# The work keeps a file of the volume open while the file "hold" is there.
printf '#!/bin/sh\ncd "%s" || exit 1\n' "$work" > build
cat >> build << 'WORK'
[ ! -e hold ] || exec 9< "$1/README"
trap 'sleep 1; echo "the work ends and reads: $(timeout -k 5 30 cat "$1/README" 2>&1)" >> events; exit 0' TERM
echo "the work starts" >> events
while :; do sleep 0.2; done
WORK
chmod 755 build
systemctl daemon-reload
begun() { [ "$(cat events)" = "the work starts" ]; }
begin() {
  : > events
  systemctl reset-failed "$(unit "$one")" 2> /dev/null
  systemctl start "$(unit "$one")"
  until_true 30 begun || fail "the work starts" "$(cat events)"
}
ok "it is enabled" systemctl enable "$consumer"
: > hold
: > events
systemctl kill -s STOP boot-check-server-0.service
mark
boot_unit=$(unit "$one")
ok "the waiting service starts without the server" timeout 10 systemctl start "$boot_unit"
check "the boot unit uses a simple start and no restart" \
  "$(prop "$boot_unit" Type), $(prop "$boot_unit" Restart)" "simple, no"
check "the boot unit uses the manager's start and stop timeouts" \
  "$(sed -n '/^Timeout/p' "$file")" ""
until_true 10 is "$consumer" active
waiting_pid=$(prop "$boot_unit" MainPID)
[[ $waiting_pid =~ ^[1-9][0-9]*$ ]] || fail "the waiting service keeps a main process" "$waiting_pid"
until_true 90 logged "$boot_unit" "$one: waiting for the server" ||
  fail "the outage outlasts the initial request" "$(log "$boot_unit")"
check "multi-user and both services are active while the work waits" \
  "$(state multi-user.target), $(state "$boot_unit"), $(state "$consumer"), $(cat events)" "active, active, active, "
check "the waiting service has no mount row" "$(row "$one")" ""
holds "the unmounted directory promptly refuses another user" \
  "$(timeout 5 runuser -u nobody -- ls "/gran/$one" 2>&1)" "Permission denied"
systemctl kill -s CONT boot-check-server-0.service
until_true 90 begun || fail "the work starts when the volume is there" "$(cat events)"
check "the original process serves the readable volume" \
  "$(prop "$boot_unit" MainPID), $(row "$one"), $(readme "$one")" "$waiting_pid, $one fuse, one, version 3"
says "the wait ends in the journal" "$boot_unit" "$one: server answered"
# stops_well <what>: checks the consumer can still read on stop and the mount ends cleanly.
stops_well() {
  : > events
  stop "$one"
  check "$1: the work ends first and can still read" "$(cat events)" \
    "the work ends and reads: one, version 3"
  check "$1: then gran removes the mount and ends well" \
    "$(row "$one")$(prop "$(unit "$one")" Result) $(prop "$(unit "$one")" ExecMainStatus)" "success 0"
}
stops_well "a stop with an open file"
begin
check "a start by hand also starts the work" "$(cat events)" "the work starts"
systemctl kill -s STOP boot-check-server-0.service
stops_well "a stop while the server does not answer"
systemctl kill -s CONT boot-check-server-0.service
begin
holds "the service is ordered after the unit that systemd makes for the mount" \
  "$(prop "$(unit "$one")" After | sed 's/\\\\/\\/g')" "gran-$instance.mount"
kill_main "$(unit "$one")"
until_true 60 ended "$consumer"
must_end "the work ends when gran is killed" "$consumer"
check "the disconnected volume still has its mount row" "$(row "$one")" "$one fuse"
holds "a timed read diagnoses the disconnected volume" "$(readme "$one")" "Transport endpoint is not connected"

say "a dead mount, with the steps of the guide"
refused "$(unit "$one")"
says "the next start refuses it" "$(unit "$one")" "already a mount point"
check "and leaves it alone" "$(row "$one")" "$one fuse"
stop "$one"
timeout 60 /usr/bin/gran umount "/gran/$one" > umount.log 2>&1
check "gran umount removes it" "$(row "$one")" ""
begin
check "and the service and the work start again" "$(cat events)" "the work starts"
stop "$one"
rm hold
for option in "" -l; do
  # With an open file, umount -l hides the mount and gran goes on.
  [ -z "$option" ] || : > hold
  begin
  if ok "umount ${option:+$option }removes the volume" until_true 20 umount ${option:+"$option"} "/gran/$one" &&
    check_output "its mount row is gone" "" row "$one"; then
    until_true 60 ended "$consumer"
    must_end "the work ends after umount $option" "$consumer"
  fi
  stop "$one"
  systemctl reset-failed "$consumer" "$(unit "$one")" 2> /dev/null
done
rm -f hold
systemctl disable "$consumer" 2> /dev/null
systemctl stop "$consumer"

# ---------------------------------------------------------------------------
say "a cache on its own disk"
stop "$two"
note file /run/systemd/system/var-cache-granary.mount /run/systemd/system/boot-check-late.service
note mount /var/cache/granary
note unit var-cache-granary.mount boot-check-late.service
before=$(tree /var/cache/granary) || { fail "the tree before the cache mount can be read" "tree read failed"; exit 1; }
disk() {
  cat > /run/systemd/system/var-cache-granary.mount << UNIT
[Unit]
Requires=boot-check-late.service
After=boot-check-late.service
[Mount]
What=boot-check
Where=/var/cache/granary
Type=tmpfs
Options=$1
UNIT
  systemctl daemon-reload
}
printf '[Service]\nType=oneshot\nExecStart=/bin/sleep 3\n' > /run/systemd/system/boot-check-late.service
disk not-an-option=1
systemctl start "$(unit "$two")" 2> /dev/null
check "if it cannot be mounted, the service does not start" "$?$(row "$two")" 1
check_output "and nothing is written below it" "$before" tree /var/cache/granary
systemctl reset-failed var-cache-granary.mount "$(unit "$two")" 2> /dev/null
disk mode=0755
start "$two"
check "the service waits for a late one" "$(findmnt -rn -o SOURCE --target "/var/cache/granary/$two")" boot-check
systemctl stop var-cache-granary.mount
check "and is stopped before it is unmounted" \
  "$(row "$two")$(on /var/cache/granary)$(state "$(unit "$two")")" inactive
check "with its cache closed" "$(prop "$(unit "$two")" Result) $(prop "$(unit "$two")" ExecMainStatus)" "success 0"
rm /run/systemd/system/var-cache-granary.mount /run/systemd/system/boot-check-late.service
systemctl daemon-reload

# ---------------------------------------------------------------------------
say "a container that starts first"
check "the host shares its mounts" "$(findmnt -rn -o PROPAGATION --target /gran)" shared
# A newer unshare cuts the new namespace off from the host unless it is told not to.
own="unshare -m"
if unshare --help | grep -- --propagation > /dev/null; then own+=" --propagation unchanged"; fi
cat > container << 'CONTAINER'
#!/bin/sh
mount "--make-r$1" / && echo $$ > "pid-$1" && exec sleep 1000
CONTAINER
# contained <propagation>: a process in a mount namespace of its own.
contained() {
  background "container-$1" "exec $own sh container $1"
  until_true 10 test -s "pid-$1" || fail "the container starts" "$(state "boot-check-container-$1.service")"
}
contained slave
contained private
start "$two"
seen() { look "/proc/$(cat "pid-$1")/root/gran/$two/README"; }
check "sees the volume with rslave" "$(seen slave)" "two, version 1"
holds "and not with private" "$(seen private)" "No such file or directory"
end container-slave
end container-private

# ---------------------------------------------------------------------------
say "beside gran-mount@.service"
note tree /var/cache/granary/tools
note folder /etc/granary/mounts $units/gran-mount@.service.d
note file /usr/local/bin/gran $units/gran-mount@.service $units/gran-mount@.service.d/10-systemd-219.conf \
  /etc/granary/mounts/tools.env
note mount $work/old-mount
old="gran-mount@tools.service"
note unit $old
install -m 755 "$gran" /usr/local/bin/gran
ok "the old service is installed" install_unit "$REPO_ROOT/packaging/gran-mount@.service"
[ "$version" -ge 235 ] || install -D -m 644 "$REPO_ROOT/packaging/gran-mount-systemd-219.conf" \
  $units/gran-mount@.service.d/10-systemd-219.conf
mkdir -p /etc/granary/mounts old-mount
cat > /etc/granary/mounts/tools.env << ENV
GRAN_ENDPOINT=https://127.0.0.1:18444
GRAN_PIN=${pins[1]}
GRAN_ROOT_KEY=ed25519:$(hexkey "$two")
GRAN_VOLUME=tools
GRAN_MOUNTPOINT=$work/old-mount
ENV
systemctl daemon-reload
start "$one"
ok "the old service starts" systemctl start $old
old_works() { look old-mount/README > /dev/null; }
until_true 30 old_works
check "all three can be read" "$(look old-mount/README);$(readme "$one");$(readme "$two");" \
  "two, version 1;one, version 3;two, version 1;"
ok "the old one is stopped" systemctl stop $old
ok "gran umount still reaches a new one" timeout 60 /usr/bin/gran umount "/gran/$two"
until_true 20 is "$(unit "$two")" inactive
check "whose service ends well" "$(row "$two")$(state "$(unit "$two")") $(prop "$(unit "$two")" Result)" "inactive success"
check "and the last one still works" "$(readme "$one")" "one, version 3"

# ---------------------------------------------------------------------------
if [ -n "$format" ]; then
  say "upgrade, removal and new installation"
  systemctl enable "$(unit "$two")" 2> /dev/null
  seq_drop_in "$long" 41 || exit 1
  settings() {
    local name
    for name in "$one" "$two" "$long"; do
      if [ -L "$units/multi-user.target.wants/$(unit "$name")" ]; then printf 'enabled '; else printf 'disabled '; fi
    done
    ls "$units/$(unit "$long").d"
  }
  # goes_on <what>: the volume that is mounted works with the process from before.
  goes_on() {
    check "$1: the running service goes on" \
      "$(prop "$(unit "$one")" MainPID) $(state "$(unit "$one")") $(readme "$one")" "$pid active one, version 3"
  }
  chmod 751 /gran
  pid=$(prop "$(unit "$one")" MainPID)
  action=reinstall
  if [ "$format" = deb ]; then
    action=upgrade
    ok "a newer package can be made" newer_package
    old_version=$(dpkg-query -W -f '${Version}' granary-client)
    ok "it is installed over a running service" put_in newer.deb
    check "and is the newer version" "$(dpkg-query -W -f '${Version}' granary-client)" "$old_version+boot.check"
  else
    ok "it is reinstalled over a running service" put_in
  fi
  goes_on "$action"
  check "$action: /gran keeps its mode" "$(stat -c %a /gran)" 751
  chmod 755 /gran
  check "$action: the settings are as before" "$(settings)" "enabled enabled disabled seq.conf"
  systemctl disable "$(unit "$two")" 2> /dev/null
  kept=$(tree /etc/granary /var/cache/granary) || { fail "the tree before package removal can be read" "tree read failed"; exit 1; }
  ok "it is removed while a volume is mounted" remove_client
  goes_on "removal"
  check "removal: the settings stay, with the change made just before" "$(settings)" \
    "enabled disabled disabled seq.conf"
  action=removal
  if [ "$format" = deb ]; then
    ok "it is purged" purge_client
    action=purge
    goes_on "$action"
  fi
  check_output "$action: cards and directories stay" "$kept" tree /etc/granary /var/cache/granary
  check "$action: the settings stay" "$(settings)" "enabled disabled disabled seq.conf"
  ok "it is installed again" put_in
  goes_on "new installation"
  check "new installation: the instances are as before the removal" \
    "$(for name in "$one" "$two" "$long"; do systemctl is-enabled "$(unit "$name")"; done 2>&1 | tr '\n' ' ')" \
    "enabled disabled disabled "
  no_drop_ins
fi

# ---------------------------------------------------------------------------
say "a start by hand without the server"
stop "$one"
# Pause the in-memory server so recovery sees the same publications.
ok "the server is stopped" systemctl kill -s STOP boot-check-server-0.service
mark
boot_unit=$(unit "$one")
ok "the service starts with the server stopped" timeout 10 systemctl start "$boot_unit"
waiting_pid=$(prop "$boot_unit" MainPID)
[[ $waiting_pid =~ ^[1-9][0-9]*$ ]] || fail "the service has a main process" "$waiting_pid"
until_true 90 logged "$boot_unit" "$one: waiting for the server" ||
  fail "the service waits for the server" "$(log "$boot_unit")"
check "the same process is active without a mount row" \
  "$(state "$boot_unit"), $(prop "$boot_unit" MainPID), $(row "$one")" "active, $waiting_pid, "
ok "the server resumes" systemctl kill -s CONT boot-check-server-0.service
until_true 90 readable "$one" || fail "the volume becomes readable" "$(log "$boot_unit")"
check_output "the recovered volume serves the expected file" "one, version 3" readme "$one"
check "the same process serves the volume" \
  "$(state "$boot_unit"), $(prop "$boot_unit" MainPID), $(row "$one")" "active, $waiting_pid, $one fuse"
