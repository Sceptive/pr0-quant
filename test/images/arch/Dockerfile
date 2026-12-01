# sshd test target for Arch Linux (rolling).  --build-arg CLASSICAL=1 for the NonCompliant variant.
# On arm64 hosts use an Arch Linux ARM base (amd64 emulation breaks sshd's seccomp sandbox).
ARG BASE=archlinux:latest
FROM ${BASE}
ARG CLASSICAL=0
# NOPQHOSTKEY=1: remove the ML-DSA host key and pin classical HostKey lines (PQ host key creation test)
ARG NOPQHOSTKEY=0
# pacman 7 download sandbox does not work inside containers
RUN sed -i "s/^\[options\]/[options]\nDisableSandbox/" /etc/pacman.conf \
 && pacman -Sy --noconfirm --needed openssh sudo procps-ng && pacman -Scc --noconfirm \
 && ssh-keygen -A \
 && useradd -m -s /bin/bash pqtest && echo 'pqtest:pqtest' | chpasswd \
 && echo 'pqtest ALL=(ALL:ALL) ALL' > /etc/sudoers.d/pqtest && chmod 440 /etc/sudoers.d/pqtest \
 && install -d -o pqtest -g pqtest -m 700 /home/pqtest/.ssh
COPY authorized_keys /home/pqtest/.ssh/authorized_keys
RUN chown pqtest:pqtest /home/pqtest/.ssh/authorized_keys && chmod 600 /home/pqtest/.ssh/authorized_keys \
 && if [ "$CLASSICAL" = 1 ]; then printf '\n# test fixture: classical-only KEX\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n' >> /etc/ssh/sshd_config; fi \
 && if [ "$NOPQHOSTKEY" = 1 ]; then rm -f /etc/ssh/ssh_host_mldsa*; printf "\n# test fixture: classical host keys only\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_rsa_key\n" >> /etc/ssh/sshd_config; fi \
 && /usr/sbin/sshd -t
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
