#!/usr/bin/env bash
# Offline regression fixtures for CentOS 7 IPC exhaustion and legacy curl.
set -e
cd "$(dirname "$0")/.."
bash -n server_audit.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed '/^main_audit() {/,$d' server_audit.sh > "$tmp/functions.sh"
source "$tmp/functions.sh"
set -e
fail() { echo "FAIL: $*" >&2; exit 1; }
contains() { grep -Fq -- "$2" <<< "$1" || fail "missing '$2'"; }
absent() { if grep -Fq -- "$2" <<< "$1"; then fail "unexpected '$2'"; fi; }

printf '%s\n' 'key semid perms nsems uid gid cuid cgid otime ctime' > "$tmp/sem"
for i in $(seq 1 126); do
  printf '0 %s 600 1 48 48 48 48 0 1700000000\n' "$i"
done >> "$tmp/sem"
out=$(audit_sem_summary 128 32000 250 32 < "$tmp/sem")
contains "$out" 'IPC_SEM arrays=126/128 (98.4%) semaphores=126/32000 (0.4%)'
contains "$out" 'IPC_FINDING CRITICAL'
contains "$out" 'IPC_SEM_OWNER uid=48 arrays=126 never_operated=126'
out=$(head -n 97 "$tmp/sem" | audit_sem_summary 128 32000 250 32)
contains "$out" 'IPC_FINDING WARNING'
absent "$out" 'CRITICAL'
out=$(head -n 8 "$tmp/sem" | audit_sem_summary 128 32000 250 32)
contains "$out" 'arrays=7/128 (5.5%)'
absent "$out" 'IPC_FINDING'
out=$(head -n 1 "$tmp/sem" | audit_sem_summary 128 32000 250 32)
contains "$out" 'arrays=0/128'
absent "$out" 'IPC_FINDING'
out=$(printf '%s\n' 'key semid perms nsems uid gid cuid cgid otime ctime' '0 1 600 95 0 0 0 0 1 1700000000' | audit_sem_summary 128 100 250 32)
contains "$out" 'semaphores=95/100 (95.0%)'
contains "$out" 'IPC_FINDING CRITICAL'

pin_fixture() {
  local url_authority="$1"
  local args=(curl -q)
  audit_curl_pin "$@" || return 1
  printf 'authority=%s\n' "$url_authority"
  printf '%s\n' "${args[@]}"
}
AUDIT_CURL_MODE=connect-to
out=$(pin_fixture app.test 443 192.0.2.10 8443)
contains "$out" '--connect-to'
contains "$out" 'app.test:443:192.0.2.10:8443'
contains "$out" 'authority=app.test'
AUDIT_CURL_MODE=resolve
out=$(pin_fixture app.test 443 192.0.2.10 443)
contains "$out" '--resolve'
contains "$out" 'app.test:443:192.0.2.10'
absent "$out" '--connect-to'
out=$(pin_fixture app.test 443 192.0.2.10 8443)
contains "$out" 'app.test:8443:192.0.2.10'
contains "$out" 'authority=app.test:8443'
contains "$out" 'Host: app.test'
out=$(pin_fixture 127.0.0.1 8083 127.0.0.1 8083)
absent "$out" '--resolve'
absent "$out" '--connect-to'
if pin_fixture app.test 443 '[::1]' 443; then fail 'legacy IPv6 pinning should fail closed'; fi
AUDIT_CURL_MODE=direct-only
if pin_fixture app.test 443 192.0.2.10 443; then fail 'no safe pinning should fail closed'; fi

TCP_OK=1
TCP_LISTEN='LISTEN 0 128 192.0.2.10:8080 0.0.0.0:*'
AUDIT_LOCAL_IPS=$'192.0.2.10\n2001:db8::10'
contains "$(audit_upstream http://192.0.2.10:8080)" 'LISTENER PRESENT'
contains "$(audit_upstream https://192.0.2.10:8443)" 'NO MATCHING LISTENER'
contains "$(audit_upstream https://198.51.100.10:8443)" 'non-local or unconfirmed'
contains "$(audit_upstream 'https://[2001:db8::10]:8443')" 'NO MATCHING LISTENER'
echo 'PASS: IPC limits, owner accounting, curl pinning, local IPv4/IPv6 upstreams'
