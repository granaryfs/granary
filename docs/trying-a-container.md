<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Try GranaryFS in a container

The image builds the `gran` client and the `granary-server` binary from the
checkout. The runtime image contains the binaries, the sample README and
licence files. Run the commands from the repository root.

Install either [Podman](https://podman.io/docs/installation) or
[Docker](https://docs.docker.com/get-docker/). On macOS or Windows, start
your Podman machine or Docker Desktop before building the image.

## Build and run with Podman

```sh
podman build -f Containerfile -t localhost/granary:local .
podman run --rm --network none localhost/granary:local
```

## Build and run with Docker

```sh
docker build -f Containerfile -t granary:local .
docker run --rm --network none granary:local
```

The container prints the content identifier and length of each chunk in the
bundled README, then exits. For an interactive shell, override the entry point.

```sh
podman run --rm -it --network none --entrypoint /bin/sh localhost/granary:local -i
```

You can run `gran thresh /usr/share/doc/granary/README.md` at the prompt.
Type `exit` to leave. With Docker, use `docker run` and the `granary:local` tag.

## Use your own files

Open a shell in a folder containing `example.txt` that your container engine
can access. The file must be readable by the image's non-root user. Bind the
folder read-only at `/input` and pass the client command after the image name.

```sh
podman run --rm --network none --volume "$PWD:/input:ro" \
  localhost/granary:local thresh /input/example.txt
```

With Docker, use `docker run` and the `granary:local` tag.

## Try publishing and reading a file

Build the demo image and run it with Podman or Docker. It generates its own
TLS certificate, starts a temporary server, publishes a signed file, and
reads it back over container loopback.

```sh
podman build --target demo -t localhost/granary:demo .
podman run --rm --network none localhost/granary:demo
```

```sh
docker build -f Containerfile --target demo -t granary:demo .
docker run --rm --network none granary:demo
```

## Run a server

For a long-running server, select `/usr/local/bin/granary-server` as the
entry point and provide the TLS files, listener and store configuration.
[Operating the server](operating-the-server.md) ·
[Publishing through the client](operating-the-server.md#publishing-through-the-client)

<a id="demo-a-granary-filesystem-mount"></a>

## Demo a GranaryFS filesystem mount

With Python 3 and OpenSSL installed, run the smoke test with `--fuse`
against the regular runtime image. The test mounts the published sample as
a read-only filesystem, reads `hello` through it, and unmounts the volume.

```sh
python3 -I scripts/test-container-image.py podman localhost/granary:local --fuse
```

The container engine's Linux host or VM must provide `/dev/fuse`. The demo
runs the mount as root in a separate disposable container with that device
and `CAP_SYS_ADMIN`. The two containers share an isolated loopback
network. The server and publisher run as the image's non-root user with
their normal capabilities. The FUSE demo was verified on Linux arm64 with
rootless Podman and Docker Engine.
[Docker FUSE flags](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)

For a persistent mount on Linux, including writable setup, use the
[mount guide](operating-a-mount.md).
