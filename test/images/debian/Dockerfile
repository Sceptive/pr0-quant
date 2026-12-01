# sshd test target for Debian/Ubuntu releases.
#   --build-arg BASE=debian:11|debian:12|debian:13|ubuntu:20.04|ubuntu:24.04
#   --build-arg CLASSICAL=1  -> append a classical-only KexAlgorithms line (NonCompliant variant)
ARG BASE=debian:12
FROM ${BASE}
ARG CLASSICAL=0
ENV DEBIAN_FRONTEND=noninteractive
# EOL releases move to archive mirrors; fall back to them when the normal mirror is gone.
RUN set -e; \
    if ! apt-get update -q; then \
      for f in /etc/apt/sources.list /etc/apt/sources.list.d/*; do [ -f "$f" ] && sed -i \
        -e 's#deb.debian.org/debian-security#archive.debian.org/debian-security#' \
        -e 's#security.debian.org/debian-security#archive.debian.org/debian-security#' \
        -e 's#deb.debian.org/debian#archive.debian.org/debian#' \
        -e 's#archive.ubuntu.com/ubuntu#old-releases.ubuntu.com/ubuntu#' \
        -e 's#ports.ubuntu.com/ubuntu-ports#old-releases.ubuntu.com/ubuntu#' "$f"; done; \
      apt-get update -q; fi; \
    PKGS="openssh-server sudo procps"; \
    if ! apt-get install -y -q --no-install-recommends $PKGS; then \
      echo "retrying without the security suite (arch dropped from LTS)"; \
      sed -i "/-security/d" /etc/apt/sources.list 2>/dev/null || true; \
      for f in /etc/apt/sources.list.d/*.sources; do [ -f "$f" ] && sed -i "s/ [a-z]*-security//" "$f"; done; \
      apt-get update -q && apt-get install -y -q --no-install-recommends $PKGS; fi; \
    rm -rf /var/lib/apt/lists/*
# Like most containers: no init system; refuse service (re)starts from package scripts.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d \
 && mkdir -p /run/sshd && ssh-keygen -A \
 && useradd -m -s /bin/bash pqtest && echo 'pqtest:pqtest' | chpasswd && usermod -aG sudo pqtest \
 && install -d -o pqtest -g pqtest -m 700 /home/pqtest/.ssh
COPY authorized_keys /home/pqtest/.ssh/authorized_keys
RUN chown pqtest:pqtest /home/pqtest/.ssh/authorized_keys && chmod 600 /home/pqtest/.ssh/authorized_keys \
 && if [ "$CLASSICAL" = 1 ]; then printf '\n# test fixture: classical-only KEX\nKexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256\n' >> /etc/ssh/sshd_config; fi \
 && /usr/sbin/sshd -t
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
