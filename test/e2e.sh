#!/usr/bin/env bash
# End-to-end test of pr0quant against the test matrix.
#
#   test/e2e.sh                 Linux targets (docker compose)
#   WITH_FREEBSD=1 test/e2e.sh  also FreeBSD 13/14/15 VMs (test/freebsd/run.sh, needs QEMU)
#
# Requires: docker (compose v2), jq. Builds the pr0quant image and resets every target first.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
cd "$HERE"

pass=0; fail=0
ok()   { pass=$((pass + 1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad()  { fail=$((fail + 1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }
step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

# --- setup ------------------------------------------------------------------
step "setup"
mkdir -p keys
[ -f keys/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C pr0quant-test -f keys/id_ed25519
cp keys/id_ed25519.pub images/debian/authorized_keys
cp keys/id_ed25519.pub images/arch/authorized_keys

case "$(uname -m)" in arm64|aarch64) export ARCH_BASE="${ARCH_BASE:-menci/archlinuxarm:latest}" ;; esac

docker build -q -t pr0quant "$ROOT" >/dev/null
docker compose up -d --build --force-recreate --wait >/dev/null 2>&1 || docker compose up -d --build --force-recreate
LINUX="debian11,debian12,debian12-classical,debian13,ubuntu20,ubuntu24,ubuntu24-classical,arch,arch-classical,arch-nopqkey,rollback"
ALL="$LINUX"

if [ "${WITH_FREEBSD:-0}" = 1 ]; then
  for v in 13 14 15; do "$HERE/freebsd/run.sh" reset "$v" >/dev/null; done
  "$HERE/freebsd/run.sh" start 13 14 15
  ALL="$LINUX,freebsd13,freebsd14,freebsd15"
fi

SSHDIR="$(mktemp -d)"; OUT="$(mktemp -d)"
trap 'rm -rf "$SSHDIR" "$OUT"' EXIT
cp ssh_config.test "$SSHDIR/config"
cp keys/id_ed25519 "$SSHDIR/id_ed25519"
chmod 644 "$SSHDIR/id_ed25519"   # readable by the container user; pr0quant makes private copies itself
sleep 2

pqrun() {  # pqrun <env...> -- <pr0quant args...>   (database at /out/pr0quant.db, shared by all calls)
  local envs=()
  while [ "$1" != "--" ]; do envs+=(-e "$1"); shift; done; shift
  docker run --rm --network pr0quant-test --add-host host.docker.internal:host-gateway \
    -v "$SSHDIR:/ssh:ro" -v "$OUT:/out" -e PR0QUANT_SUDO_PASSWORD=pqtest ${envs[@]+"${envs[@]}"} \
    pr0quant "$@" 2>"$OUT/stderr.log" || true
}
# Matrix steps always check live (--recheck); the database step below tests saved results.
pq() {
  local pre=()
  while [ "$1" != "--" ]; do pre+=("$1"); shift; done; shift
  pqrun ${pre[@]+"${pre[@]}"} -- "$@" --recheck --accept-new --json
}

verdict() { jq -r --arg a "$2" '.results[] | select(.target.alias==$a) | (.verdict_after // .verdict)' "$1"; }
summary() { jq -r --arg a "$2" '.results[] | select(.target.alias==$a) | .remediation_summary // ""' "$1"; }

expect_verdict() {  # file alias expected label
  local got; got="$(verdict "$1" "$2")"
  if [ "$got" = "$3" ]; then ok "$4: $2 is $3"; else bad "$4: $2 expected $3, got '${got:-<missing>}'"; fi
}
expect_summary() {  # file alias regex label
  local got; got="$(summary "$1" "$2")"
  if [[ "$got" =~ $3 ]]; then ok "$4: $2 summary matches /$3/"; else bad "$4: $2 summary '$got' !~ /$3/"; fi
}

# --- 1. check ---------------------------------------------------------------
step "check (initial state)"
pq -- check --only "$ALL" > "$OUT/check1.json"
initial() {  # expected verdict before remediation (bash 3 compatible, no associative arrays)
  case "$1" in
    debian12|debian13|ubuntu24|arch|arch-nopqkey) echo COMPLIANT ;;
    *) echo NON_COMPLIANT ;;
  esac
}
for a in ${ALL//,/ }; do expect_verdict "$OUT/check1.json" "$a" "$(initial "$a")" check; done
for a in debian11 ubuntu20; do
  r="$(jq -r --arg a "$a" '.results[] | select(.target.alias==$a) | .remediability.kind' "$OUT/check1.json")"
  [ "$r" = upgrade ] && ok "check: $a needs an OpenSSH upgrade" || bad "check: $a remediability '$r' (expected upgrade)"
done

# --- 2. dry run changes nothing ---------------------------------------------
step "remediate --dry-run"
pq -- remediate --dry-run --only "$ALL" > "$OUT/dry.json"
planned="$(jq '[.results[].actions[] | select(.dry_run == false)] | length' "$OUT/dry.json")"
[ "$planned" = 0 ] && ok "dry-run executed no remote changes" || bad "dry-run executed $planned real actions"
pq -- check --only "$ALL" > "$OUT/check2.json"
for a in ${ALL//,/ }; do expect_verdict "$OUT/check2.json" "$a" "$(initial "$a")" "after dry-run"; done

# --- 3. remediate (upgrades not approved: no TTY, no --yes) ------------------
step "remediate (config fixes; upgrades declined)"
pq -- remediate --only "$LINUX" --exclude rollback > "$OUT/rem.json"
for a in debian12-classical ubuntu24-classical arch-classical arch-nopqkey; do
  expect_verdict "$OUT/rem.json" "$a" COMPLIANT remediate
done
expect_summary "$OUT/rem.json" arch-nopqkey "HostKey .*ssh_host_mldsa44_ed25519_key" "pq host key"
expect_summary "$OUT/rem.json" ubuntu20 "declined" remediate
expect_summary "$OUT/rem.json" debian11 "declined" remediate
pq -- check --only "$LINUX" > "$OUT/check3.json"
for a in debian12-classical ubuntu24-classical arch-classical; do expect_verdict "$OUT/check3.json" "$a" COMPLIANT "re-check"; done
hk="$(jq -r '.results[] | select(.target.alias=="arch-nopqkey") | .before.kexinit.host_key | join(",")' "$OUT/check3.json")"
[[ "$hk" == *ssh-mldsa44-ed25519* ]] && ok "arch-nopqkey now offers ssh-mldsa44-ed25519" || bad "arch-nopqkey host keys: $hk"

# --- 4. approved upgrade, repo has nothing newer ----------------------------
step "remediate --yes debian11 (upgrade approved)"
pq -- remediate --yes --only debian11 > "$OUT/up.json"
expect_summary "$OUT/up.json" debian11 "no PQ-capable OpenSSH" upgrade
expect_verdict "$OUT/up.json" debian11 NON_COMPLIANT upgrade

# --- 5. strict policy ---------------------------------------------------------
step "remediate --strict"
pq -- remediate --strict --only debian12,debian13,arch > "$OUT/strict.json"
for a in debian12 debian13 arch; do expect_verdict "$OUT/strict.json" "$a" COMPLIANT strict; done
for port in 2212 2213; do
  if ssh -F none -i keys/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
       -o BatchMode=yes -o KexAlgorithms=curve25519-sha256 -p "$port" pqtest@localhost true 2>/dev/null; then
    bad "strict: classical-only client still accepted on :$port"
  else ok "strict: classical-only client rejected on :$port"; fi
done
docker run --rm --network pr0quant-test -v "$SSHDIR:/ssh:ro" --entrypoint sh pr0quant -c \
  'cp /ssh/id_ed25519 /tmp/k && chmod 600 /tmp/k && ssh -F none -i /tmp/k -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -l pqtest debian12 true' \
  && ok "strict: PQ client (OpenSSH 10) logs in to debian12" || bad "strict: PQ client login to debian12 failed"

# --- 6. rollback on failed verification ---------------------------------------
step "rollback (forced verification failure)"
pq PR0QUANT_TEST_FAIL_VERIFY=1 -- remediate --only rollback > "$OUT/rb.json"
expect_summary "$OUT/rb.json" rollback "rolled back" rollback
pq -- check --only rollback > "$OUT/rb2.json"
expect_verdict "$OUT/rb2.json" rollback NON_COMPLIANT "after rollback"
n="$(docker compose exec -T rollback sh -c 'ls /etc/ssh/sshd_config.d | grep -vc bak || true')"
[ "${n:-0}" = 0 ] && ok "rollback: drop-in removed" || bad "rollback: $n drop-in file(s) left"

# --- 7. FreeBSD ---------------------------------------------------------------
if [ "${WITH_FREEBSD:-0}" = 1 ]; then
  step "FreeBSD"
  pq -- remediate --only freebsd14,freebsd15 > "$OUT/fb.json"
  for a in freebsd14 freebsd15; do
    expect_verdict "$OUT/fb.json" "$a" COMPLIANT freebsd
    expect_summary "$OUT/fb.json" "$a" "sshd_config block" freebsd
  done
  pq -- remediate --strict --only freebsd15 > "$OUT/fb15s.json"
  expect_verdict "$OUT/fb15s.json" freebsd15 COMPLIANT "freebsd strict"
  # openssh-portable switch (forced; base OpenSSH 10.0 already supports PQ) on 14, whose pkg repo is live
  pq PR0QUANT_TEST_FORCE_UPGRADE=1 -- remediate --yes --only freebsd14 > "$OUT/fb14p.json"
  expect_verdict "$OUT/fb14p.json" freebsd14 COMPLIANT "freebsd pkg path"
  sshd="$(jq -r '.results[] | select(.target.alias=="freebsd14") | .after.host.sshd_path' "$OUT/fb14p.json")"
  [ "$sshd" = /usr/local/sbin/sshd ] && ok "freebsd14 now runs openssh-portable" || bad "freebsd14 sshd is '$sshd'"
  # 13.x is EOL: pkg repo gone -> clean failure, then a plain config fix (root login, csh shell)
  pq PR0QUANT_TEST_FORCE_UPGRADE=1 -- remediate --yes --only freebsd13 > "$OUT/fb13p.json"
  expect_summary "$OUT/fb13p.json" freebsd13 "no FreeBSD package repository" "freebsd13 EOL pkg"
  pq -- remediate --only freebsd13 > "$OUT/fb13.json"
  expect_verdict "$OUT/fb13.json" freebsd13 COMPLIANT "freebsd13 config (root/csh)"
fi

# --- 8. database: saved results and added targets ------------------------------
step "database"
pqrun -- forget >/dev/null
pqrun -- check --only debian12,ubuntu20 --accept-new --json > "$OUT/db1.json"
pqrun -- check --only debian12,ubuntu20 --accept-new --json > "$OUT/db2.json"
grep -q "debian12: COMPLIANT (saved" "$OUT/stderr.log" && ok "db: saved result reused, not checked again" || bad "db: debian12 was checked again"
[ "$(verdict "$OUT/db2.json" ubuntu20)" = NON_COMPLIANT ] && ok "db: saved result in report" || bad "db: ubuntu20 missing from second report"
pqrun -- check --only debian12 --recheck --accept-new --json > /dev/null
grep -q "checking debian12" "$OUT/stderr.log" && ok "db: --recheck checks again" || bad "db: --recheck did not check"
pqrun -- add --host debian13 --user pqtest --alias added13 >/dev/null
pqrun -- list > "$OUT/list.txt"
grep -q "^added13 .*debian13:22" "$OUT/list.txt" && ok "db: added target listed" || bad "db: added target not listed"
pqrun -- check --only added13 --accept-new --json > "$OUT/db3.json"
expect_verdict "$OUT/db3.json" added13 COMPLIANT "db added target"
pqrun -- remove added13 >/dev/null
pqrun -- list > "$OUT/list.txt"
grep -q "^added13 " "$OUT/list.txt" && bad "db: removed target still listed" || ok "db: added target removed"

# --- 9. HTTPS: scan, saved services, strict, added target ----------------------
step "HTTPS scan"
pqrun -- scan 10.213.47.40-45 -P 80,443,8443 --json > "$OUT/scan.json"
n="$(jq '.results | length' "$OUT/scan.json" 2>/dev/null || echo 0)"
[ "$n" = 4 ] && ok "scan found 4 HTTPS services" || bad "scan found $n HTTPS services (expected 4)"
jq -e '[.results[].target.port] | index(80) | not' "$OUT/scan.json" >/dev/null && ok "scan: plain HTTP on :80 not listed" || bad "scan listed plain HTTP"
expect_verdict "$OUT/scan.json" "https://10.213.47.41:443" COMPLIANT scan
expect_verdict "$OUT/scan.json" "https://10.213.47.42:8443" COMPLIANT scan
expect_verdict "$OUT/scan.json" "https://10.213.47.43:443" NON_COMPLIANT scan
expect_verdict "$OUT/scan.json" "https://10.213.47.44:8443" NON_COMPLIANT scan
g="$(jq -r '.results[] | select(.target.host=="10.213.47.41") | .tls.pq_groups | join(",")' "$OUT/scan.json")"
[ "$g" = X25519MLKEM768 ] && ok "scan: X25519MLKEM768 detected" || bad "scan: pq groups '$g'"
v="$(jq -r '.results[] | select(.target.host=="10.213.47.44") | .tls.version' "$OUT/scan.json")"
[ "$v" = "TLS 1.2" ] && ok "scan: TLS 1.2-only service detected" || bad "scan: tls12 version '$v'"
pqrun -- list --kind https > "$OUT/list.txt"
[ "$(grep -c '^https://10.213.47' "$OUT/list.txt")" = 4 ] && ok "scan: services saved as targets" || bad "scan: services not saved"
pqrun -- check --kind https --json > "$OUT/hc.json"
grep -q "https://10.213.47.41:443: COMPLIANT (saved" "$OUT/stderr.log" && ok "https: saved result reused" || bad "https: saved result not reused"
pqrun -- check --kind https --strict --json > "$OUT/hs.json"
expect_verdict "$OUT/hs.json" "https://10.213.47.41:443" PARTIAL "https strict"
expect_verdict "$OUT/hs.json" "https://10.213.47.42:8443" COMPLIANT "https strict"
pqrun -- add --https --host tls-pq --alias webpq >/dev/null
pqrun -- check --only webpq --json > "$OUT/hw.json"
expect_verdict "$OUT/hw.json" webpq COMPLIANT "https added target"
pqrun -- remediate --only "https://10.213.47.43:443" --recheck --json > "$OUT/hr.json"
a="$(jq '[.results[].actions[]] | length' "$OUT/hr.json")"
[ "$a" = 0 ] && ok "https: remediate is check-only" || bad "https: remediate ran $a actions"
pqrun -- remove webpq "https://10.213.47.44:8443" >/dev/null
pqrun -- list --kind https > "$OUT/list.txt"
[ "$(grep -cE '^(https://|webpq)' "$OUT/list.txt")" = 3 ] && ok "https: targets removed" || bad "https: remove failed"

# --- reports ------------------------------------------------------------------
step "reports"
jq -e . "$OUT"/pr0quant-report-*.json >/dev/null && ok "JSON reports are valid" || bad "invalid JSON report"
ls "$OUT"/pr0quant-report-*.html >/dev/null 2>&1 && ok "HTML reports written" || bad "no HTML report"
mkdir -p "$ROOT/pr0quant-out/e2e"; cp "$OUT"/pr0quant-report-* "$ROOT/pr0quant-out/e2e/" 2>/dev/null || true

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
