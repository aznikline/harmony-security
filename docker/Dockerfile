# Multi-stage build for harmony-security. Non-interactive, non-root, resumable.
# Mount input .hap/.abc at /input (read-only); results land in /output.
#
# Supply-chain note: for release, pin the base image by digest
# (node:22-bookworm-slim@sha256:<digest>) rather than tag, and re-attest.
# The tag is used here so local builds work without a live digest lookup.

# ── stage 1: build the SDK ──────────────────────────────────────────────
FROM node:22-bookworm-slim AS package
WORKDIR /build
COPY sdk/typescript/package.json sdk/typescript/pnpm-lock.yaml* ./
RUN corepack enable && pnpm install --frozen-lockfile --prod
COPY sdk/typescript/tsconfig.json sdk/typescript/tsconfig.build.json ./
COPY sdk/typescript/src ./src
COPY sdk/typescript/bin ./bin
RUN pnpm build

# ── stage 2: runtime ─────────────────────────────────────────────────────
FROM node:22-bookworm-slim AS runtime

# Non-root user, no home dir created.
RUN groupadd --gid 10001 --non-unique hms && \
    useradd --uid 10001 --gid 10001 --no-create-home --home-dir /state hms

# Toolchain deps: git (patch apply), python3 (dayu), openjdk-17 (abcde), unzip.
RUN apt-get update && apt-get install -y --no-install-recommends \
      git openssh-client python3 python3-pip ca-certificates unzip \
      openjdk-17-jre-headless graphviz \
    && rm -rf /var/lib/apt/lists/*

ENV JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
ENV PATH="${JAVA_HOME}/bin:${PATH}"
ENV GIT_TERMINAL_PROMPT=0
ENV HOME=/state
ENV CODEX_HOME=/state
ENV HARMONY_SECURITY_STATE_DIR=/output/.harmony-security-state

# Install the SDK globally from the build stage tarball.
COPY --from=package /build /build
RUN cd /build && npm pack --pack-destination /tmp && \
    npm install --global /tmp/wizout-harmony-security-*.tgz && \
    rm -rf /tmp/*.tgz

# harmonyos toolchain: abcde + dayu, staged under /state/tools.
# (Operator mounts or bakes these in; the scripts auto-detect the root.)
RUN mkdir -p /state/tools /input /output /state/.harmony-security
ENV HARMONYOS_TOOLCHAIN_ROOT=/state/tools

# Directories owned by the runtime user.
RUN chown -R 10001:10001 /output /state && chmod 700 /state /output

USER 10001:10001
WORKDIR /state

# Default: print help. Override CMD to scan.
ENTRYPOINT ["harmony-security"]
CMD ["--help"]
