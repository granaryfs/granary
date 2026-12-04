<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Try Granary in a container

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

To serve from the image, select `/usr/local/bin/granary-server` as the entry
point and provide the TLS files, listener and store configuration. For native
Linux mounts, follow the mount guide. [Operating the server](operating-the-server.md) ·
[Operating a mount](operating-a-mount.md)
