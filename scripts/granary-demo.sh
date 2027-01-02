#!/bin/bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

# Prints the SPKI pin of a fresh certificate for the loopback server.
create_demo_certificate() {
    local work=$1
    openssl req -x509 -sha384 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
        -noenc -days 1 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
        -out "$work/cert.pem" -keyout "$work/key.pem" 2> "$work/tls.log" || {
        cat "$work/tls.log" >&2
        return 1
    }
    openssl x509 -in "$work/cert.pem" -pubkey -noout > "$work/public.pem" || return
    openssl pkey -pubin -in "$work/public.pem" -outform der > "$work/spki.der" || return
    openssl dgst -sha256 -binary "$work/spki.der" > "$work/spki.sha256" || return
    local encoded
    encoded=$(openssl base64 -A -in "$work/spki.sha256") || return
    printf 'sha256/%s\n' "$encoded"
}

# Replaces the caller with a standalone in-memory server on the given address.
serve_demo() {
    local work=$1
    GRANARY_STORE=memory: GRANARY_LISTEN="$3" RUST_LOG=info \
        GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true \
        GRANARY_TLS_CERT="$work/cert.pem" GRANARY_TLS_KEY="$work/key.pem" \
        exec "$2"
}

# Publishes the prepared source tree and prints the generated public key.
publish_demo_tree() {
    local work=$1 endpoint=$3 pin=$4 key
    timeout --kill-after=2s 20s "$2" publish "$work/store" "$work/source" example --publish-mode legacy-server \
        --endpoint "$endpoint" --pin "$pin" --key-seed "$work/home/seed" > "$work/publish.log" 2>&1 || {
        cat "$work/publish.log" >&2
        return 1
    }
    key=$(sed -n 's/^generated publishing key: \(ed25519:[0-9a-f]\{64\}\)$/\1/p' "$work/publish.log") || return
    if [ "${#key}" -ne 72 ]; then
        echo 'The demo publish did not report a signing key.' >&2
        return 1
    fi
    printf '%s\n' "$key"
}

wait_for_server_exit() {
    local max_sleeps=$1 shutdown_attempt=0 remaining_jobs
    while :; do
        # The server is this Bash instance's only background job. Its job
        # table tracks child exit independently of permission to signal it.
        # Listing jobs clears completed entries while preserving wait status.
        jobs >/dev/null || return 1
        # Capture the listing through a pipe. The jobs builtin can report
        # success after a failed write to a file.
        remaining_jobs=$(jobs -p) || return 1
        [ -z "$remaining_jobs" ] && return 0
        [ "$shutdown_attempt" -lt "$max_sleeps" ] || return 1
        shutdown_attempt=$((shutdown_attempt + 1))
        sleep 0.1
    done
}

stop_server() {
    local shutdown_sleeps=100 kill_sleeps
    kill -TERM "$server_pid" 2>/dev/null || :
    if ! wait_for_server_exit "$shutdown_sleeps"; then
        echo 'The demo server did not shut down cleanly.' >&2
        # A child can exit between the final TERM poll and the KILL attempt.
        kill_sleeps=$shutdown_sleeps
        kill -KILL "$server_pid" 2>/dev/null || kill_sleeps=0
        if wait_for_server_exit "$kill_sleeps"; then
            wait "$server_pid" || :
        elif [ "$kill_sleeps" -eq 0 ]; then
            echo "Could not send SIGKILL to the demo server (pid $server_pid)." >&2
        else
            echo "Could not verify that the demo server (pid $server_pid) exited after SIGKILL." >&2
        fi
        server_pid=
        return 1
    fi
    server_status=0
    wait "$server_pid" || server_status=$?
    server_pid=
    return "$server_status"
}

cleanup() {
    # Keep the status the script is exiting with. A failed removal is
    # reported, and becomes the status only when nothing failed before it.
    local status=$? removal_status=0
    # A report to a pipe that nobody reads must not end the cleanup.
    trap '' PIPE
    if [ -n "$server_pid" ]; then
        stop_server || :
    fi
    rm -rf -- "$work" || removal_status=$?
    if [ "$removal_status" -ne 0 ]; then
        # A failed write to stderr must not replace the status kept above.
        echo "Could not remove the demo work directory: $work" >&2 || :
        [ "$status" -ne 0 ] || status=$removal_status
    fi
    exit "$status"
}

# Run the standalone container demo when executed directly.
demo_main() {
    # Shutdown relies on Bash's job table. Dash's jobs -p can return an empty
    # listing in a command substitution while the server is still running.
    set -eu
    umask 077
    work=$(mktemp -d)
    server_pid=

    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    HOME="$work/home"
    export HOME
    mkdir "$HOME" "$work/source"
    printf 'Hello from Granary\n' > "$work/source/hello"

    pin=$(create_demo_certificate "$work")
    endpoint=https://127.0.0.1:8443
    : > "$work/server.log"
    (serve_demo "$work" granary-server 127.0.0.1:8443) > "$work/server.log" 2>&1 &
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
    key=$(publish_demo_tree "$work" gran "$endpoint" "$pin")
    timeout --kill-after=2s 20s gran --log-filter warn cat example hello \
        --endpoint "$endpoint" --pin "$pin" --root-key "$key" > "$work/readback"
    if ! cmp -s "$work/source/hello" "$work/readback"; then
        echo 'The demo readback differed from the published sample.' >&2
        exit 1
    fi
    stop_server
    printf '%s\n' 'Published a signed sample.' 'Read hello back over TLS:'
    cat "$work/readback"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    demo_main
fi
