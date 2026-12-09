# Container image

<!-- description: Run the OpenXet server from its container image on GHCR: which tags exist, trying it in dev mode, configuring it with a file or environment variables, and building the image yourself. -->

Every push to `main` or `postgres-index` publishes the server image to
`ghcr.io/qomraio/s3-open-xet` for `linux/amd64` and `linux/arm64`. Every
other push and every pull request builds it the same way and checks that
it starts, without publishing it (`.github/workflows/image.yml`).

| Tag | Points at |
| --- | --------- |
| `postgres-index`, `main` | The newest build of that branch. |
| `sha-<commit>` | One commit's build, such as `sha-ff16d80`. Pin this in production. |
| `latest` | The newest build of `main`. |

The image runs `openxet serve` as an unprivileged user (uid 10001), keeps
its data directory in the volume `/data`, and listens on port 8080. It
contains Debian's `git`, which the Git role needs.

## Try it

```bash
docker run --rm -p 8080:8080 -v openxet-data:/data ghcr.io/qomraio/s3-open-xet:postgres-index
```

With no configuration the server starts in
[dev mode](../reference/config.md#dev-mode) and prints a token. Use it as
in the [hf and git quickstart](../quickstart-hub.md):

```bash
export HF_ENDPOINT=http://localhost:8080 HF_TOKEN=oxt_…
hf upload dev/demo ./model.safetensors
```

The image sets `server.public_url` to `http://localhost:8080`, which fits
this `docker run`. When clients reach the server at any other URL, set
`OPENXET_SERVER__PUBLIC_URL` to it, or every transfer URL the server
hands out points at the wrong place.

## Configure it

Mount a configuration file and pass it to `serve`:

```bash
docker run -p 8080:8080 -v openxet-data:/data \
  -v ~/.config/openxet:/etc/openxet:ro \
  ghcr.io/qomraio/s3-open-xet:postgres-index \
  serve --config /etc/openxet/openxet.toml --data-dir /data
```

Paths inside the file, such as `credentials_file` or `password_file`, are
paths inside the container, so point them under `/etc/openxet`. Give the
secret files to uid 10001 with mode `0600` (`sudo chown 10001 FILE`):
`serve` must read them, and refuses one that other users can read.

Every key can also be set as an environment variable,
`OPENXET_<SECTION>__<KEY>` ([configuration](../reference/config.md)), for
example the index and the bucket:

```bash
docker run -p 8080:8080 -v openxet-data:/data -v /srv/openxet:/etc/openxet:ro \
  -e OPENXET_SERVER__PUBLIC_URL=https://xet.example.com \
  -e OPENXET_INDEX__URL=postgres://openxet@db.example.com/openxet \
  -e OPENXET_INDEX__PASSWORD_FILE=/etc/openxet/db-password \
  -e OPENXET_STORAGE__URL=s3://my-bucket/openxet \
  -e OPENXET_STORAGE__CREDENTIALS_FILE=/etc/openxet/s3-credentials \
  ghcr.io/qomraio/s3-open-xet:postgres-index
```

Keep secrets in mounted files, not in `-e`: `docker inspect` shows every
environment variable.

## Build it yourself

```bash
docker build --build-arg OPENXET_GIT_COMMIT=$(git rev-parse --short HEAD) -t openxet .
```

The build uses the same Rust as `rust-toolchain.toml`, from an image
pinned by digest, and `cargo build --locked`.

## Licences

OpenXet is Apache-2.0; its `LICENSE` and `NOTICE` are in
`/usr/share/doc/openxet`. The image ships Debian's unmodified `git`
package under GPL-2.0, which OpenXet runs as a separate program.
`/usr/share/doc/openxet/git-source.txt` names its exact version and where
its source is.
