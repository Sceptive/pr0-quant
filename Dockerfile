# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Cache dependencies separately from sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main(){}' > src/main.rs && cargo build --release && rm -rf src
COPY src ./src
COPY templates ./templates
RUN touch src/main.rs && cargo build --release && cp target/release/pr0quant /usr/local/bin/pr0quant

FROM debian:trixie-slim
# OpenSSH 10.x client: fallback backend for PQ-only servers (sntrup) and verification; sshpass for password auth.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client sshpass ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 -s /usr/sbin/nologin pr0quant \
 && install -d -o pr0quant -g pr0quant -m 700 /home/pr0quant/.ssh \
 && install -d -o pr0quant -g pr0quant /out /ssh
COPY --from=build /usr/local/bin/pr0quant /usr/local/bin/pr0quant
USER pr0quant
ENV HOME=/home/pr0quant TERM=xterm-256color
WORKDIR /out
VOLUME ["/out"]
ENTRYPOINT ["/usr/local/bin/pr0quant"]
