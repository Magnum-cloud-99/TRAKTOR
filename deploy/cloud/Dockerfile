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
#
# Sandbox audit tools (23 Des 2026): real binaries for /sandbox/run,
# argv fixed in src/web/sandbox_api.rs, run as unprivileged traktor.
# apt: nmap, whatweb, sqlmap (nikto is non-free in Debian and
# testssl.sh apt is old/slow, both from pinned GitHub tarballs).
# pip venv /opt/tools:
# wafw00f, sslyze, dirsearch. Go release binaries (pinned amd64):
# subfinder, httpx, katana, nuclei, ffuf, amass. Nuclei templates:
# sparse subset http/misconfiguration + http/technologies only.
FROM rust:1.100.1-slim-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY settings.toml settings.full.toml settings.clean.toml settings.indonesia.toml settings.lite.toml ./
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN cargo build --release --locked --bin rustxng

FROM debian:bookworm-slim AS tools
ARG SUBFINDER_VER=2.17.0
ARG HTTPX_VER=1.13.1
ARG KATANA_VER=1.9.0
ARG NUCLEI_VER=3.11.1
ARG FFUF_VER=2.3.0
ARG AMASS_VER=4.2.0
ARG NUCLEI_TEMPLATES_VER=v10.5.4
ARG NIKTO_VER=2.6.1
ARG TESTSSL_SHA=24efe86cebe7fd643d256acefc3ca49b45dbdfe8
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates curl unzip git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eu; \
    mkdir -p /opt/bin; \
    for spec in \
      "subfinder https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VER}/subfinder_${SUBFINDER_VER}_linux_amd64.zip" \
      "httpx https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VER}/httpx_${HTTPX_VER}_linux_amd64.zip" \
      "katana https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VER}/katana_${KATANA_VER}_linux_amd64.zip" \
      "nuclei https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_amd64.zip" \
    ; do \
      set -- $spec; \
      curl -fsSL -o "$1.zip" "$2"; \
      unzip -o -q "$1.zip" "$1" -d /opt/bin; \
    done; \
    curl -fsSL -o ffuf.tar.gz "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_linux_amd64.tar.gz"; \
    tar -xzf ffuf.tar.gz -C /opt/bin ffuf; \
    curl -fsSL -o amass.zip "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VER}/amass_Linux_amd64.zip"; \
    unzip -o -q amass.zip "amass_Linux_amd64/amass" -d /dl; \
    mv /dl/amass_Linux_amd64/amass /opt/bin/amass; \
    chmod 755 /opt/bin/*; \
    ls -la /opt/bin
RUN mkdir -p /opt/nikto \
    && curl -fsSL "https://github.com/sullo/nikto/archive/refs/tags/${NIKTO_VER}.tar.gz" \
       | tar -xz -C /opt/nikto --strip-components=1 "nikto-${NIKTO_VER}/program" \
    && ls /opt/nikto/program/nikto.pl
RUN mkdir -p /opt/testssl \
    && curl -fsSL "https://github.com/drwetter/testssl.sh/archive/${TESTSSL_SHA}.tar.gz" \
       | tar -xz -C /opt/testssl --strip-components=1 \
    && ls /opt/testssl/testssl.sh
RUN git clone --depth 1 --branch "${NUCLEI_TEMPLATES_VER}" \
      --filter=blob:none --sparse \
      https://github.com/projectdiscovery/nuclei-templates.git /opt/nuclei-templates \
    && cd /opt/nuclei-templates \
    && git sparse-checkout set http/misconfiguration http/technologies \
    && rm -rf .git \
    && find /opt/nuclei-templates/http -mindepth 2 -type d -exec rm -rf {} + \
    && test -f /opt/nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml \
    && grep -R -E '^[[:space:]]*severity:[[:space:]]*(info|low)[[:space:]]*$' \
         --include='*.yaml' /opt/nuclei-templates | wc -l \
         > /opt/nuclei-templates/.traktor-info-low-count \
    && test "$(cat /opt/nuclei-templates/.traktor-info-low-count)" -gt 100 \
    && echo "nuclei info/low templates: $(cat /opt/nuclei-templates/.traktor-info-low-count)" \
    && find /opt/nuclei-templates -name '*.yaml' | wc -l
# Small wordlist for ffuf/dirsearch (authorized-only): first 300
# entries of SecLists common.txt, so rate-10 runs finish in time.
RUN mkdir -p /opt/wordlists \
    && curl -fsSL https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \
       | head -n 300 > /opt/wordlists/common.txt \
    && wc -l /opt/wordlists/common.txt

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="TRAKTOR (on-demand cloud)"
RUN apt-get update \
    && apt-get install --no-install-recommends -y \
       ca-certificates nmap whatweb sqlmap openssl host bsdextrautils curl procps mawk \
       perl libnet-ssleay-perl libxml-writer-perl python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && printf '%s\n' '#!/bin/sh' 'exec perl /opt/nikto/program/nikto.pl "$@"' \
       > /usr/local/bin/nikto \
    && printf '%s\n' '#!/bin/sh' 'exec bash /opt/testssl/testssl.sh "$@"' \
       > /usr/local/bin/testssl \
    && chmod 755 /usr/local/bin/nikto /usr/local/bin/testssl \
    && python3 -m venv /opt/tools \
    && /opt/tools/bin/pip install --no-cache-dir \
       wafw00f==2.4.2 sslyze==7.0.1 dirsearch==0.5.0 \
    && useradd --system --uid 10001 --create-home traktor
COPY --chmod=755 --from=tools /opt/bin/ /usr/local/bin/
COPY --from=tools /opt/nikto /opt/nikto
COPY --from=tools /opt/testssl /opt/testssl
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
COPY --from=tools /opt/wordlists /opt/wordlists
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
    HOME=/tmp \
    RUST_LOG=warn
# Render/Railway inject PORT; the binary reads it (SEARXNG_PORT wins).
EXPOSE 29483
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD bash -c 'p=${PORT:-29483}; exec 3<>/dev/tcp/127.0.0.1/$p && printf "GET /healthz HTTP/1.0\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 "'
ENTRYPOINT ["/usr/local/bin/rustxng"]
CMD ["--bind", "0.0.0.0"]
