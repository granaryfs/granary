#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

set -eu
umask 077
work=$(mktemp -d)
server_pid=

stop_server() {
    kill -TERM "$server_pid" 2>/dev/null || :
    shutdown_attempt=0
    while kill -0 "$server_pid" 2>/dev/null; do
        if [ "$shutdown_attempt" -ge 100 ]; then
            echo 'The demo server did not shut down cleanly.' >&2
            kill -KILL "$server_pid" 2>/dev/null || :
            wait "$server_pid" || :
            server_pid=
            return 1
        fi
        shutdown_attempt=$((shutdown_attempt + 1))
        sleep 0.1
    done
    server_status=0
    wait "$server_pid" || server_status=$?
    server_pid=
    return "$server_status"
}

cleanup() {
    if [ -n "$server_pid" ]; then
        stop_server || :
    fi
    rm -rf -- "$work"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

HOME="$work/home"
export HOME
mkdir "$HOME" "$work/source"
printf 'Hello from Granary\n' > "$work/source/hello"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -noenc -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -out "$work/cert.pem" -keyout "$work/key.pem" 2> "$work/tls.log" || {
    cat "$work/tls.log" >&2
    exit 1
}
openssl x509 -in "$work/cert.pem" -pubkey -noout > "$work/public.pem"
openssl pkey -pubin -in "$work/public.pem" -outform der > "$work/spki.der"
openssl dgst -sha256 -binary "$work/spki.der" > "$work/spki.sha256"
pin="sha256/$(openssl base64 -A -in "$work/spki.sha256")"
endpoint=https://127.0.0.1:8443

: > "$work/server.log"
GRANARY_STORE=memory: GRANARY_LISTEN=127.0.0.1:8443 RUST_LOG=info \
    GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true \
    GRANARY_TLS_CERT="$work/cert.pem" GRANARY_TLS_KEY="$work/key.pem" \
    granary-server > "$work/server.log" 2>&1 &
server_pid=$!
startup_attempt=0
until grep -Fq '"addr":"127.0.0.1:8443"' "$work/server.log"; do
    if ! kill -0 "$server_pid" 2>/dev/null || [ "$startup_attempt" -ge 100 ]; then
        echo 'The demo server did not start.' >&2
        cat "$work/server.log" >&2
        exit 1
    fi
    startup_attempt=$((startup_attempt + 1))
    sleep 0.1
done

timeout --kill-after=2s 20s gran publish "$work/store" "$work/source" example --publish-mode legacy-server \
    --endpoint "$endpoint" --pin "$pin" --key-seed "$HOME/seed" > "$work/publish.log" 2>&1 || {
    cat "$work/publish.log" >&2
    exit 1
}
key=$(sed -n 's/^generated publishing key: \([0-9a-f]\{64\}\)$/\1/p' "$work/publish.log")
if [ "${#key}" -ne 64 ]; then
    echo 'The demo publish did not report a signing key.' >&2
    exit 1
fi
timeout --kill-after=2s 20s gran --log-filter warn cat example hello \
    --endpoint "$endpoint" --pin "$pin" --root-key "ed25519:$key" > "$work/readback"
if ! cmp -s "$work/source/hello" "$work/readback"; then
    echo 'The demo readback differed from the published sample.' >&2
    exit 1
fi
stop_server
printf '%s\n' 'Published a signed sample.' 'Read hello back over TLS:'
cat "$work/readback"
