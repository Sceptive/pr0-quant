#!/usr/bin/env bash
# FreeBSD sshd test targets in QEMU.
#
#   test/freebsd/run.sh start 13|14|15     download (once), boot and provision a VM
#   test/freebsd/run.sh stop  13|14|15|all
#   test/freebsd/run.sh status
#   test/freebsd/run.sh reset 13|14|15     discard the VM disk overlay (fresh install on next start)
#
# Ports on the host: FreeBSD 13 -> 2313, 14 -> 2314, 15 -> 2315 (guest :22).
# Provisioning (first boot, over the serial console with expect):
#   * user pqtest (password pqtest) with the test key from test/keys/id_ed25519.pub
#   * 13: doas (permit nopass pqtest); 14/15: sudo (wheel, password).
#     If packages can't be installed (13.x is EOL, its pkg repo is gone), root key login is enabled instead.
#   * sshd enabled with a classical-only KexAlgorithms line (NonCompliant fixture)
#
# Host requirements: qemu, xz, expect, curl, socat (or a BSD nc with -U). arm64 hosts use aarch64 images + HVF/KVM,
# x86_64 hosts use amd64 images + KVM/HVF. Override with FREEBSD_ARCH=amd64|aarch64.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# Images are large (~600 MB each): keep them out of the source tree.
WORK="${PR0QUANT_FREEBSD_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/pr0quant-freebsd}"
KEY="$HERE/../keys/id_ed25519.pub"

release_of() {
  case "$1" in
    13) echo "13.5" ;;
    14) echo "14.5" ;;
    15) echo "15.1" ;;
    *) echo "unknown FreeBSD major version: $1 (use 13, 14 or 15)" >&2; exit 2 ;;
  esac
}

host_arch() {
  if [ -n "${FREEBSD_ARCH:-}" ]; then echo "$FREEBSD_ARCH"; return; fi
  case "$(uname -m)" in arm64|aarch64) echo aarch64 ;; *) echo amd64 ;; esac
}

image_url() {
  # Plain (non cloud-init) images: "<name>.qcow2.xz" up to 14.x, "<name>-ufs.qcow2.xz" from 15.0.
  local rel="$1" arch="$2" sub name mirror suffix
  if [ "$arch" = aarch64 ]; then sub="aarch64"; name="FreeBSD-${rel}-RELEASE-arm64-aarch64"
  else sub="amd64"; name="FreeBSD-${rel}-RELEASE-amd64"; fi
  for mirror in "https://download.freebsd.org/releases/VM-IMAGES" \
                "http://ftp-archive.freebsd.org/pub/FreeBSD-Archive/old-releases/VM-IMAGES"; do
    for suffix in "-ufs.qcow2.xz" ".qcow2.xz"; do
      local url="$mirror/${rel}-RELEASE/${sub}/Latest/${name}${suffix}"
      if curl -sfI "$url" >/dev/null; then echo "$url"; return; fi
    done
  done
  echo "no VM image found for FreeBSD $rel ($arch)" >&2; return 1
}

accel() {
  case "$(uname -s)" in
    Darwin) echo hvf ;;
    Linux) [ -w /dev/kvm ] && echo kvm || echo tcg ;;
    *) echo tcg ;;
  esac
}

firmware() {
  for d in /opt/homebrew/share/qemu /usr/local/share/qemu /usr/share/qemu /usr/share/AAVMF /usr/share/qemu-efi-aarch64; do
    for f in edk2-aarch64-code.fd AAVMF_CODE.fd QEMU_EFI.fd; do
      [ -f "$d/$f" ] && { echo "$d/$f"; return; }
    done
  done
  echo "no aarch64 UEFI firmware found (install qemu-efi-aarch64 / homebrew qemu)" >&2; exit 1
}

start() {
  local major="$1" rel arch dir port url base
  rel="$(release_of "$major")"; arch="$(host_arch)"; dir="$WORK/$major"; port="23$major"
  mkdir -p "$dir"
  if [ -f "$dir/qemu.pid" ] && kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null; then
    echo "FreeBSD $rel already running on localhost:$port"
    if [ ! -f "$dir/provisioned" ]; then provision "$major" "$dir" && touch "$dir/provisioned"; fi
    wait_ssh "$port"; return
  fi
  [ -f "$KEY" ] || { echo "missing $KEY; run test/e2e.sh once or ssh-keygen -t ed25519 -f test/keys/id_ed25519" >&2; exit 1; }

  base="$dir/base-$rel-$arch.qcow2"
  if [ ! -f "$base" ]; then
    url="$(image_url "$rel" "$arch")" || exit 1
    echo "downloading $url"
    curl -fL --retry 3 -o "$base.xz" "$url"
    xz -d "$base.xz"
  fi
  if [ ! -f "$dir/disk.qcow2" ]; then
    qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$dir/disk.qcow2" 12G
    rm -f "$dir/provisioned"
  fi

  local acc; acc="$(accel)"
  local cpu="host"; [ "$acc" = tcg ] && cpu="max"
  local common=(-m 2048 -smp 2 -accel "$acc" -cpu "$cpu"
    -drive "if=virtio,file=$dir/disk.qcow2,format=qcow2"
    -netdev "user,id=n0,hostfwd=tcp::${port}-:22" -device virtio-net-pci,netdev=n0
    -serial "unix:$dir/console.sock,server,nowait" -display none -monitor none
    -pidfile "$dir/qemu.pid" -daemonize)
  rm -f "$dir/console.sock"
  if [ "$arch" = aarch64 ]; then
    qemu-system-aarch64 -M virt -bios "$(firmware)" "${common[@]}"
  else
    qemu-system-x86_64 -M q35 "${common[@]}"
  fi
  echo "FreeBSD $rel ($arch, $acc) booting; console: $dir/console.sock"

  if [ ! -f "$dir/provisioned" ]; then
    provision "$major" "$dir"
    touch "$dir/provisioned"
  fi
  wait_ssh "$port"
  echo "FreeBSD $rel ready on localhost:$port"
}

provision() {
  local major="$1" dir="$2" pub priv
  pub="$(cat "$KEY")"
  if [ "$major" = 13 ]; then
    priv='env ASSUME_ALWAYS_YES=yes pkg install -y doas && echo "permit nopass pqtest" > /usr/local/etc/doas.conf'
  else
    priv='env ASSUME_ALWAYS_YES=yes pkg install -y sudo && echo "%wheel ALL=(ALL:ALL) ALL" > /usr/local/etc/sudoers.d/wheel'
  fi
  echo "provisioning over serial console (first boot can take a few minutes)…"
  PQ_SOCK="$dir/console.sock" PQ_PUB="$pub" PQ_PRIV="$priv" expect <<'EXPECT'
set timeout 900
log_user 0
if {[auto_execok socat] ne ""} {
  spawn socat - UNIX-CONNECT:$env(PQ_SOCK)
} else {
  spawn nc -U $env(PQ_SOCK)
}
send "\r"
expect {
  "login:" {}
  timeout { puts stderr "no login prompt on console"; exit 1 }
  eof { puts stderr "console connection closed"; exit 1 }
}
send "root\r"
expect -re {(#|\$) $}
send "sh\r"
send "PS1='PQREADY> '\r"
expect "PQREADY> "
proc run {cmd} {
  send "$cmd; echo PQRC=\$?\r"
  expect -re {PQRC=([0-9]+)}
  set rc $expect_out(1,string)
  expect "PQREADY> "
  if {$rc != 0} { puts stderr "provision step failed (rc=$rc): $cmd" }
  return $rc
}
run "pw useradd pqtest -m -G wheel -s /bin/sh"
run "echo pqtest | pw usermod pqtest -h 0"
run "mkdir -p /home/pqtest/.ssh && echo '$env(PQ_PUB)' > /home/pqtest/.ssh/authorized_keys"
run "chown -R pqtest:pqtest /home/pqtest/.ssh && chmod 700 /home/pqtest/.ssh && chmod 600 /home/pqtest/.ssh/authorized_keys"
run "printf '\\n# test fixture: classical-only KEX\\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\\n' >> /etc/ssh/sshd_config"
run "sysrc sshd_enable=YES && (service sshd restart || service sshd start)"
if {[run "$env(PQ_PRIV)"] != 0} {
  # EOL releases (13.x) have no package repository any more: allow root login with the test key instead.
  puts stderr "package install failed; enabling root login with the test key"
  run "mkdir -p /root/.ssh && echo '$env(PQ_PUB)' > /root/.ssh/authorized_keys && chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys"
  run "sed -i '' '1i\\
PermitRootLogin prohibit-password
' /etc/ssh/sshd_config && service sshd restart"
}
send "exit\r"
send "exit\r"
EXPECT
}

wait_ssh() {
  local port="$1" i
  for i in $(seq 1 120); do
    if (exec 3<>/dev/tcp/127.0.0.1/"$port" && head -c 4 <&3 | grep -q SSH) 2>/dev/null; then return 0; fi
    sleep 2
  done
  echo "sshd on localhost:$port did not come up" >&2; return 1
}

stop() {
  local major="$1" dir pid
  dir="$WORK/$major"
  if [ -f "$dir/qemu.pid" ]; then
    pid="$(cat "$dir/qemu.pid")"
    kill "$pid" 2>/dev/null && echo "stopped FreeBSD $major (pid $pid)" || true
    rm -f "$dir/qemu.pid"
  fi
}

cmd="${1:-status}"; shift || true
case "$cmd" in
  start) [ $# -eq 0 ] && set -- 13 14 15; for v in "$@"; do start "$v"; done ;;
  stop) if [ "${1:-all}" = all ]; then for v in 13 14 15; do stop "$v"; done; else for v in "$@"; do stop "$v"; done; fi ;;
  reset) for v in "$@"; do stop "$v"; rm -f "$WORK/$v/disk.qcow2" "$WORK/$v/provisioned"; done ;;
  status)
    for v in 13 14 15; do
      if [ -f "$WORK/$v/qemu.pid" ] && kill -0 "$(cat "$WORK/$v/qemu.pid")" 2>/dev/null; then
        echo "FreeBSD $v: running on localhost:23$v"; else echo "FreeBSD $v: stopped"; fi
    done ;;
  *) sed -n '2,16p' "$0"; exit 2 ;;
esac
