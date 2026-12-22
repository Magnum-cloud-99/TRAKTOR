# TRAKTOR on-demand cloud image (Render Free / Railway Free).
#
# Deliberately smaller than the root Dockerfile: only the server binary
# (no rustxng-index / rustxng-wikidump) and no poppler, so the image pulls
# and cold-starts faster on a sleeping free instance. Trade-off: PDF text
# extraction that needs poppler is unavailable in this image; search and
# HTML extraction are unaffected. Use the root Dockerfile when PDF matters.
#
# Fail-closed by construction: TRAKTOR_REQUIRE_TOKEN=1 makes the process
# refuse to start unless the platform provides a >=32-char TRAKTOR_TOKEN,
# so this image can never come up as an open public search proxy.
FROM rust:1.100.1-slim-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY settings.toml settings.full.toml settings.clean.toml settings.indonesia.toml settings.lite.toml ./
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN cargo build --release --locked --bin rustxng

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="TRAKTOR (on-demand cloud)"
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home traktor
WORKDIR /app
COPY --chmod=755 --from=build /app/target/release/rustxng /usr/local/bin/rustxng
RUN printf '%s\n' '# Overrides laid over the built-in lite profile.' > /app/settings.toml \
 && chmod 644 /app/settings.toml
COPY --chmod=644 LICENSE NOTICE /app/
USER traktor
ENV SEARXNG_SETTINGS_PATH=/app/settings.toml \
    RUSTXNG_PROFILE=lite \
    SEARXNG_BIND_ADDRESS=0.0.0.0 \
    TRAKTOR_REQUIRE_TOKEN=1 \
    SEARXNG_ENABLE_METRICS=0 \
    RUST_LOG=warn
# Render/Railway inject PORT; the binary reads it (SEARXNG_PORT wins).
EXPOSE 29483
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bash -c 'p=${PORT:-29483}; exec 3<>/dev/tcp/127.0.0.1/$p && printf "GET /healthz HTTP/1.0\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 "'
ENTRYPOINT ["/usr/local/bin/rustxng"]
CMD ["--bind", "0.0.0.0"]
