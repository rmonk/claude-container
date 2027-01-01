# Claude Code workstation image for container_server, built by GitHub Actions on pushes to main
# and pulled from ghcr.io/rmonk/claude-code. To build it locally instead (Compose builds need
# BuildKit, which Podman's Docker API doesn't support):
#
#   podman build --pull -t ghcr.io/rmonk/claude-code:latest claude/
#
# CI builds it for linux/amd64 and linux/arm64. The release downloads below pick their
# binary from `dpkg --print-architecture` (amd64 or arm64), mapped to each project's naming.
#
# Tool versions are the `ARG *_VERSION` defaults below (the Go tools' at the top, the rest one
# before each install step). The claude/versions script shows which are out of date (`check`),
# rewrites them to the latest releases (`bump [tool...]`), or prints --build-arg flags for a
# one-off latest build without editing anything (`build-args [tool...|all]`):
#
#   podman build --pull $(claude/versions build-args gh leaktk) -t ghcr.io/rmonk/claude-code:latest claude/
#
# Go and the Go tools built from source. trzsz, leaktk, gh, yq and actionlint publish release
# binaries built with an older Go and older modules (Trivy flagged all of them; actionlint's
# was still on go1.26.1), so they're built here from their release tags with this Go and
# those modules raised to their latest versions. The module downloads are verified against
# go.sum and the Go checksum database.
ARG GO_VERSION=1.27.5
ARG LEAKTK_VERSION=0.3.13
ARG TRZSZ_VERSION=1.2.2
ARG GH_VERSION=2.108.0
ARG ACTIONLINT_VERSION=1.7.12
ARG YQ_VERSION=4.55.1
FROM docker.io/library/golang:${GO_VERSION}-trixie AS gotools
ARG LEAKTK_VERSION
ARG TRZSZ_VERSION
ARG GH_VERSION
ARG ACTIONLINT_VERSION
ARG YQ_VERSION
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=local
# trzsz: `tsz <file>` downloads through the browser terminal and `trz` uploads (ttyd's
# enableTrzsz option in compose.yaml). Works inside tmux.
RUN set -e; git clone -q --depth 1 --branch "v$TRZSZ_VERSION" https://github.com/trzsz/trzsz-go /src/trzsz; \
    cd /src/trzsz; \
    go get golang.org/x/text@latest golang.org/x/image@latest golang.org/x/sys@latest golang.org/x/term@latest \
      github.com/klauspost/compress@latest; \
    go mod tidy; mkdir -p /out; go build -ldflags "-s -w" -o /out/ ./cmd/trz ./cmd/tsz ./cmd/trzsz
# LeakTK secret scanner, with the version stamps its Makefile sets. github.com/docker/docker
# stays at its last +incompatible release (its remaining fixes are only in moby/moby v29), and
# cel-go at v0.31.0, the last release before its module moved to cel.dev/cel-go.
RUN set -e; git clone -q --depth 1 --branch "v$LEAKTK_VERSION" https://github.com/leaktk/leaktk /src/leaktk; \
    cd /src/leaktk; commit=$(git rev-parse HEAD); \
    go get golang.org/x/crypto@latest golang.org/x/text@latest golang.org/x/net@latest golang.org/x/sys@latest \
      github.com/klauspost/compress@latest github.com/google/cel-go@v0.31.0 github.com/moby/sys/user@latest \
      go.opentelemetry.io/otel/trace@latest github.com/docker/docker@latest github.com/andybalholm/brotli@latest; \
    go mod tidy; \
    go build -ldflags "-s -w -X=github.com/leaktk/leaktk/pkg/version.Version=$LEAKTK_VERSION -X=github.com/leaktk/leaktk/pkg/version.Commit=$commit" \
      -o /out/leaktk .; \
    cp completions/bash/leaktk /out/leaktk.bash-completion; \
    /out/leaktk version
# GitHub CLI, with the version stamps its build script sets, and its man pages. Its token is a
# placeholder the proxy replaces with the real one (see GH_TOKEN in compose.yaml).
RUN set -e; git clone -q --depth 1 --branch "v$GH_VERSION" https://github.com/cli/cli /src/gh; \
    cd /src/gh; date=$(git log -1 --format=%cs); \
    go get golang.org/x/crypto@latest golang.org/x/net@latest golang.org/x/sys@latest golang.org/x/term@latest \
      golang.org/x/text@latest; \
    go mod tidy; \
    go build -ldflags "-s -w -X github.com/cli/cli/v2/internal/build.Version=$GH_VERSION -X github.com/cli/cli/v2/internal/build.Date=$date" \
      -o /out/gh ./cmd/gh; \
    go run ./cmd/gen-docs --man-page --doc-path /out/man1; \
    /out/gh --version
# Workflow linter (actionlint runs shellcheck on `run:` blocks) and mikefarah's yq (Debian's yq
# is the Python jq wrapper).
RUN set -e; git clone -q --depth 1 --branch "v$ACTIONLINT_VERSION" https://github.com/rhysd/actionlint /src/actionlint; \
    cd /src/actionlint; \
    go get golang.org/x/sys@latest golang.org/x/sync@latest; \
    go mod tidy; \
    go build -ldflags "-s -w -X github.com/rhysd/actionlint.version=$ACTIONLINT_VERSION" -o /out/actionlint ./cmd/actionlint; \
    /out/actionlint --version
RUN set -e; git clone -q --depth 1 --branch "v$YQ_VERSION" https://github.com/mikefarah/yq /src/yq; \
    cd /src/yq; \
    go get golang.org/x/net@latest golang.org/x/text@latest golang.org/x/sys@latest; \
    go mod tidy; \
    go build -ldflags "-s -w" -o /out/yq .; \
    /out/yq --version

FROM debian:trixie-slim
# upgrade: Debian security fixes newer than the base image (e.g. zlib1g).
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends \
      bash git openssh-client ca-certificates curl ripgrep jq tmux less nano vim procps xz-utils make \
      python3 python3-pip python3-venv pipx \
      python3-yaml python3-requests python3-dateutil python3-jinja2 python3-tabulate \
      python3-jsonschema python3-bs4 python3-lxml python3-openpyxl python3-pandas \
      podman buildah crun \
      file unzip zip bzip2 zstd tree xxd bsdextrautils patch rsync openssl gnupg sqlite3 \
      fd-find shellcheck bc gettext-base moreutils lsof git-lfs \
      bind9-dnsutils netcat-openbsd iproute2 \
      build-essential skopeo shfmt \
 && ln -s /usr/bin/fdfind /usr/local/bin/fd \
 && rm -rf /var/lib/apt/lists/*
# Rootless image builds (podman build / buildah) inside this container. The user runs with
# no-new-privs and no capabilities, so newuidmap can't work: with no /etc/subuid entries
# podman maps only the user's own uid (files in images all end up owned by root, hence
# ignore_chown_errors). A fresh /proc can't be mounted here, so RUN steps use chroot
# isolation (which bind-mounts /proc) on the host network (whose only way out is the
# proxy); `podman run` doesn't work. Layers go in ~/.local/share/containers, on the home volume.
RUN : > /etc/subuid && : > /etc/subgid \
 && printf '%s\n' '[storage]' 'driver = "overlay"' '' '[storage.options.overlay]' 'ignore_chown_errors = "true"' \
      > /etc/containers/storage.conf \
 && printf '%s\n' '[containers]' 'netns = "host"' 'cgroups = "disabled"' '' \
      '[engine]' 'cgroup_manager = "cgroupfs"' 'events_logger = "file"' \
      > /etc/containers/containers.conf
ENV BUILDAH_ISOLATION=chroot
# ttyd isn't packaged in Debian; use its static release build.
ARG TTYD_VERSION=1.7.7
RUN set -e; arch=$(dpkg --print-architecture); case $arch in amd64) a=x86_64;; arm64) a=aarch64;; *) echo "unsupported arch: $arch" >&2; exit 1;; esac; \
    base=https://github.com/tsl0922/ttyd/releases/download/$TTYD_VERSION; cd /tmp; \
    curl -fsSLO --retry 3 $base/ttyd.$a; curl -fsSL --retry 3 $base/SHA256SUMS | grep " ttyd.$a\$" | sha256sum -c -; \
    install -m 755 ttyd.$a /usr/local/bin/ttyd; rm ttyd.$a
# Node.js LTS from nodejs.org (Debian's is 20, which ignores HTTP(S)_PROXY). With
# NODE_USE_ENV_PROXY=1 (24+), fetch and http(s) in node/npm/npx go through the proxy.
ARG NODE_VERSION=26.15.1
RUN set -e; arch=$(dpkg --print-architecture); case $arch in amd64) a=x64;; arm64) a=arm64;; *) echo "unsupported arch: $arch" >&2; exit 1;; esac; \
    v=$NODE_VERSION; tar=node-v$v-linux-$a.tar.xz; base=https://nodejs.org/dist/v$v; cd /tmp; \
    curl -fsSLO --retry 3 $base/$tar; curl -fsSL --retry 3 $base/SHASUMS256.txt | grep " $tar\$" | sha256sum -c -; \
    tar xJf $tar -C /usr/local --strip-components=1 --exclude='*.md' --exclude=LICENSE; rm $tar; \
    node --version; npm --version
ENV NODE_USE_ENV_PROXY=1
# Go from go.dev (Debian's lags the toolchain gate/ needs), checksum from go.dev/dl/?mode=json.
# GOPATH and the build cache default to ~/go and ~/.cache, on the home volume.
ARG GO_VERSION
RUN set -e; arch=$(dpkg --print-architecture); case $arch in amd64|arm64) ;; *) echo "unsupported arch: $arch" >&2; exit 1;; esac; \
    v=$GO_VERSION; tar=go$v.linux-$arch.tar.gz; cd /tmp; \
    sum=$(curl -fsSL --retry 3 'https://go.dev/dl/?mode=json&include=all' \
      | jq -r --arg f "$tar" 'first(.[].files[] | select(.filename == $f) | .sha256) // empty'); \
    [ -n "$sum" ] || { echo "no checksum for $tar on go.dev" >&2; exit 1; }; \
    curl -fsSLO --retry 3 https://go.dev/dl/$tar; echo "$sum  $tar" | sha256sum -c -; \
    tar xzf $tar -C /usr/local; rm $tar; /usr/local/go/bin/go version
ENV PATH=/usr/local/go/bin:$PATH
# Workflow and Dockerfile linters (actionlint is built in the gotools stage above). zizmor
# audits workflows for security problems; it publishes no checksum file; the sha256 per arch is pinned from the GitHub release asset
# digests (claude/versions updates them with the version).
ARG ZIZMOR_VERSION=1.34.0
ARG ZIZMOR_SHA256_AMD64=00033f081cb32597a3b65c1eb127d463fa2ea3a568ff3f0c0a0b7eeb4c0fed50
ARG ZIZMOR_SHA256_ARM64=c150b694fae62a0e7f543dfac0ddb3d2662a2016d3948e5fb7c15ac28212f75f
RUN set -e; arch=$(dpkg --print-architecture); case $arch in amd64) a=x86_64; sum=$ZIZMOR_SHA256_AMD64;; arm64) a=aarch64; sum=$ZIZMOR_SHA256_ARM64;; *) echo "unsupported arch: $arch" >&2; exit 1;; esac; \
    v=$ZIZMOR_VERSION; tar=zizmor-$a-unknown-linux-gnu.tar.gz; cd /tmp; \
    curl -fsSLO --retry 3 https://github.com/zizmorcore/zizmor/releases/download/v$v/$tar; echo "$sum  $tar" | sha256sum -c -; \
    mkdir zizmor; tar xzf $tar -C zizmor; install -m 755 "$(find zizmor -type f -name zizmor)" /usr/local/bin/zizmor; rm -rf zizmor $tar; \
    zizmor --version
ARG HADOLINT_VERSION=2.20.0
RUN set -e; arch=$(dpkg --print-architecture); case $arch in amd64) a=x86_64;; arm64) a=arm64;; *) echo "unsupported arch: $arch" >&2; exit 1;; esac; \
    v=$HADOLINT_VERSION; f=hadolint-linux-$a; base=https://github.com/hadolint/hadolint/releases/download/v$v; cd /tmp; \
    curl -fsSLO --retry 3 $base/$f; curl -fsSL --retry 3 $base/checksums.sha256 | grep " \*\?$f\$" | sed 's/ \*/  /' | sha256sum -c -; \
    install -m 755 $f /usr/local/bin/hadolint; rm $f; hadolint --version
# The Go tools built in the gotools stage above.
COPY --from=gotools /out/leaktk /out/trz /out/tsz /out/trzsz /out/gh /out/actionlint /out/yq /usr/local/bin/
COPY --from=gotools /out/man1/ /usr/local/share/man/man1/
COPY --from=gotools /out/leaktk.bash-completion /usr/share/bash-completion/completions/leaktk
# Attach to (or start) a tmux session running bash, so closing the tab keeps it alive.
RUN printf '%s\n' '#!/bin/sh' 'cd "$HOME/work" && exec tmux new-session -A -s main bash -l' \
      > /usr/local/bin/session \
 && chmod 755 /usr/local/bin/session
# The home template: Claude Code, opencode and safe-chain are installed into /opt/home-skel as
# uid 1000. The user itself is created when the container starts (init-user, named by
# CLAUDE_USER), which copies this template into its home volume on first use.
RUN groupadd --gid 1000 skel && useradd --uid 1000 --gid 1000 --create-home --home-dir /opt/home-skel skel
# Debian's /etc/profile resets PATH in login shells; put ours back.
RUN echo 'PATH="$HOME/.safe-chain/shims:$HOME/.safe-chain/bin:$HOME/.local/bin:$HOME/.opencode/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"' \
      > /etc/profile.d/10-user-path.sh
USER skel
ENV SHELL=/bin/bash \
    LANG=C.UTF-8
# Native install into ~/.local, owned by uid 1000, so Claude Code updates itself in the
# home volume (rebuilding the image won't downgrade it). The launcher symlink is made
# relative so the template works under any home directory.
RUN curl -fsSL --retry 3 https://claude.ai/install.sh | bash \
 && ln -sfn "$(readlink ~/.local/bin/claude | sed "s|^$HOME/.local/|../|")" ~/.local/bin/claude \
 && ~/.local/bin/claude --version \
 && mkdir -p ~/work
# opencode, the same way: its installer puts a plain binary in ~/.opencode/bin, and
# `opencode upgrade` (or its auto-update) re-runs it there, in the home volume. PATH is set
# in the profile.d line above and in init-user, so its rc-file edits are skipped.
RUN curl -fsSL --retry 3 https://opencode.ai/install | bash -s -- --no-modify-path \
 && ~/.opencode/bin/opencode --version
# Aikido safe-chain: malware/age checks for npm, pip, uv, etc. Installer pinned by checksum
# (no checksum file is published; claude/versions takes it from the GitHub release asset digest).
ARG SAFE_CHAIN_VERSION=1.5.32
ARG SAFE_CHAIN_SHA256=9da16bee83aa9210d96f6dd3f85e7580ff1315ac2445c74a0839b2b8fe56ba29
RUN set -e; v=$SAFE_CHAIN_VERSION; cd /tmp; \
    curl -fsSL --retry 3 https://github.com/AikidoSec/safe-chain/releases/download/$v/install-safe-chain.sh -o isc.sh; \
    echo "$SAFE_CHAIN_SHA256  isc.sh" | sha256sum -c -; \
    sh isc.sh --ci; rm isc.sh; rm -rf ~/.npm/_logs
USER root
# The template stays owned by uid 1000; the placeholder account goes, freeing the uid
# for CLAUDE_USER.
RUN userdel skel
COPY --chmod=755 init-user /usr/local/bin/init-user
# Without an override (compose.yaml has one) this drops to the user and opens a shell.
# Services that reuse the image with their own entrypoint (the signer) set user: 1000.
ENTRYPOINT ["/usr/local/bin/init-user"]
CMD ["/usr/local/bin/session"]
