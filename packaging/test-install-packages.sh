#!/bin/sh
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Installs the verified x86_64 release packages in disposable containers.
set -eu

if [ "$#" -ne 1 ]; then
    printf 'Usage: %s DIRECTORY\n' "$0" >&2
    exit 2
fi

# Validate the entire directory before starting any containers. The checker
# checks the package and SBOM names and prints their common release version.
package_dir=$1
script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
version=$(python3 -I "$script_dir/assemble-release.py" check-packages "$package_dir")
package_dir=$(CDPATH='' cd -- "$package_dir" && pwd -P)
client_deb=/packages/granary-client-$version-linux-amd64.deb
server_deb=/packages/granary-server-$version-linux-amd64.deb
client_rpm=/packages/granary-client-$version-linux-x86_64.rpm
server_rpm=/packages/granary-server-$version-linux-x86_64.rpm
el7_rpm=/packages/granary-client-$version-el7-x86_64.rpm

# Pass only the required package paths to each system. The mount is read-only.
run_container() {
    image=$1
    manager=$2
    shift 2
    docker run --rm -i --platform linux/amd64 --volume "$package_dir:/packages:ro" \
        --entrypoint /bin/sh "$image" -eu -s -- "$version" "$manager" "$@" <<'CONTAINER'
version=$1
manager=$2
shift 2
case "$manager" in
    apt)
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y "$@"
        ;;
    dnf)
        dnf -y install "$@"
        ;;
    zypper)
        zypper --non-interactive install --allow-unsigned-rpm "$@"
        ;;
    yum)
        sed -i -e '/^mirrorlist=/d' \
            -e 's|^#baseurl=http://mirror.centos.org/centos/\$releasever/|baseurl=https://vault.centos.org/7.9.2009/|' \
            /etc/yum.repos.d/CentOS-Base.repo
        yum -y install "$@"
        ;;
esac

# A package manager can report success even when a post-install script fails.
for folder in "/gran" "/var/cache/granary"; do
    if [ ! -d "$folder" ]; then
        printf 'The client installation did not create %s.\n' "$folder" >&2
        exit 1
    fi
done
dropin="/usr/lib/systemd/system/gran-mount@.service.d/10-systemd-219.conf"
case "$manager" in
    yum)
        if [ ! -f "$dropin" ]; then
            printf 'The el7 client RPM did not install %s.\n' "$dropin" >&2
            exit 1
        fi
        ;;
    *)
        if [ -e "$dropin" ] || [ -L "$dropin" ]; then
            printf 'The ordinary client package installed the el7 drop-in %s.\n' "$dropin" >&2
            exit 1
        fi
        ;;
esac

client_version=$(gran --version)
printf '%s\n' "$client_version"
if [ "$client_version" != "gran $version" ]; then
    printf 'Expected gran %s.\n' "$version" >&2
    exit 1
fi
set -- granary-client
if [ "$manager" != yum ]; then
    if ! getent group granary >/dev/null; then
        echo 'The server installation did not create the granary group, so check with getent group granary.' >&2
        exit 1
    fi
    if ! getent passwd granary >/dev/null; then
        echo 'The server installation did not create the granary user, so check with getent passwd granary.' >&2
        exit 1
    fi
    if [ "$(id -gn granary)" != granary ]; then
        echo 'The server account must have granary as its primary group, so check with id -gn granary.' >&2
        exit 1
    fi
    server_version=$(granary-server --version)
    printf '%s\n' "$server_version"
    if [ "$server_version" != "granary-server $version" ]; then
        printf 'Expected granary-server %s.\n' "$version" >&2
        exit 1
    fi
    set -- "$@" granary-server
fi

case "$manager" in
    apt) apt-get remove -y "$@" ;;
    dnf) dnf -y remove "$@" ;;
    zypper) zypper --non-interactive remove "$@" ;;
    yum) yum -y remove "$@" ;;
esac
CONTAINER
}

# A failed pull or install counts as a failure, and the next image still runs.
failed=
for image in docker.io/library/debian:12 docker.io/library/debian:13 \
        docker.io/library/ubuntu:22.04 docker.io/library/ubuntu:24.04 docker.io/library/ubuntu:26.04 \
        quay.io/rockylinux/rockylinux:8 quay.io/rockylinux/rockylinux:9 quay.io/rockylinux/rockylinux:10 \
        docker.io/library/fedora:45 docker.io/library/amazonlinux:2023 docker.io/opensuse/leap:16.0 \
        quay.io/centos/centos:7; do
    printf 'Testing %s\n' "$image"
    case "$image" in
        */debian:* | */ubuntu:*) set -- apt "$client_deb" "$server_deb" ;;
        */opensuse/*) set -- zypper "$client_rpm" "$server_rpm" ;;
        */centos:*) set -- yum "$el7_rpm" ;;
        *) set -- dnf "$client_rpm" "$server_rpm" ;;
    esac
    if ! run_container "$image" "$@"; then
        failed="${failed}${failed:+, }$image"
    fi
done
if [ -n "$failed" ]; then
    printf 'Package installation tests failed on %s.\n' "$failed" >&2
    exit 1
fi
