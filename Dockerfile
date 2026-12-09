# The OpenXet server image (design §9): `openxet` on Debian, with Debian's
# unmodified git, which the Git role runs as a separate program (ADR 0004).
# Built and pushed to GHCR by .github/workflows/image.yml; see
# docs/guides/container-image.md.

# The same Rust as rust-toolchain.toml, which stays out of the context so
# rustup doesn't fetch its lint components.
FROM rust:1.97.1-trixie@sha256:b1b3c9c0d921d7fa0a6d1f9ec7e4eab87f8c8ec97644c3d791450f131dec813f AS build
WORKDIR /src
COPY . .
# The context has no .git, so build.rs takes the commit from here.
ARG OPENXET_GIT_COMMIT=unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p openxet \
 && install -m 0755 target/release/openxet /usr/local/bin/openxet

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin openxet \
 && install -d -o openxet -g openxet -m 0700 /data \
 && install -d /usr/share/doc/openxet \
 && v="$(dpkg-query -W -f '${source:Package} ${source:Version}' git)" \
 && printf '%s\n' \
    "This image contains Debian's unmodified git package, ${v}, under" \
    "GPL-2.0 (/usr/share/doc/git/copyright). OpenXet runs it as a separate" \
    "program. Its exact source:" \
    "https://snapshot.debian.org/package/${v% *}/${v#* }/" \
    > /usr/share/doc/openxet/git-source.txt
COPY --from=build /usr/local/bin/openxet /usr/local/bin/openxet
COPY LICENSE NOTICE /usr/share/doc/openxet/

# Listening on every interface needs a public URL (config.md, [server]);
# this one fits `docker run -p 8080:8080`. Set your own for anything else.
ENV OPENXET_SERVER__BIND=0.0.0.0:8080 \
    OPENXET_SERVER__PUBLIC_URL=http://localhost:8080
USER openxet
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["openxet"]
CMD ["serve", "--data-dir", "/data"]
