# Build stage: templates and static files are embedded at compile time.
LABEL org.opencontainers.image.title="TRAKTOR"
FROM rust:1.100.1-slim-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY settings.toml settings.full.toml settings.clean.toml settings.indonesia.toml settings.lite.toml ./
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN cargo build --release --locked

# Runtime stage
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates poppler-utils poppler-data \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home searxng
WORKDIR /app
COPY --chmod=755 --from=build /app/target/release/rustxng /app/target/release/rustxng-index /app/target/release/rustxng-wikidump /usr/local/bin/
# The defaults and the profiles (--profile) are built into the binary. This
# file only holds overrides; mount your own over it.
RUN printf '%s\n' '# Overrides laid over the built-in defaults and the chosen --profile.' \
    '# Mount your own file here; put only the values you change.' > /app/settings.toml \
 && chmod 644 /app/settings.toml
COPY --chmod=644 LICENSE NOTICE /app/
USER searxng
ENV SEARXNG_SETTINGS_PATH=/app/settings.toml
EXPOSE 29483
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/29483 && printf "GET /healthz HTTP/1.0\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 "' 
ENTRYPOINT ["/usr/local/bin/rustxng"]
CMD ["--bind", "0.0.0.0", "--port", "29483"]
