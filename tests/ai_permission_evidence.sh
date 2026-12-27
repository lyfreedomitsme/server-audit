#!/usr/bin/env bash
# Isolated regression for permission evidence; never runs the full audit.
set -euo pipefail
export LC_ALL=C
script="${1:-server_audit.sh}"
bash -n "$script"
if [ "$(id -u)" != 0 ]; then echo "Run this fixture as root in CI or a disposable VM"; exit 1; fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
chmod 755 "$tmp"
fixture_uid=$(id -u nobody)
mkdir "$tmp/bad" "$tmp/good" "$tmp/parent" "$tmp/parent/site" "$tmp/transport"
touch "$tmp/bad/.htaccess" "$tmp/good/.htaccess" "$tmp/parent/site/.htaccess"
chmod 755 "$tmp/good" "$tmp/parent/site" "$tmp/transport"
chmod 644 "$tmp/bad"
chmod 700 "$tmp/parent"
chmod 644 "$tmp/"{bad,good,parent/site}/.htaccess
# Extract actual functions, not a copied implementation.
sed -n '/^audit_fs_cmd() {/,/^# Evidence summary is additive\./p' "$script" > "$tmp/module"
source "$tmp/module"
has() { command -v "$1" >/dev/null 2>&1; }
sep() { printf '## %s\n' "$1"; }
audit_domain_ok() { [[ "$1" =~ ^[a-z.]+$ ]]; }
AUDIT_DOMAIN=bad.example
# Fixture emulates an observed non-root httpd worker, other commands real.
eval "$(declare -f audit_fs_cmd | sed '1s/audit_fs_cmd/audit_fs_real_cmd/')"
audit_fs_cmd() {
  if [ "$1" = ps ]; then printf '%s httpd\n' "$fixture_uid"; else audit_fs_real_cmd "$@"; fi
}
cat > "$tmp/report" <<EOF
## INCIDENT — WEB STACK / VHOST ROUTING / UPSTREAM HEALTH
APP_ROOT bad.example source=configured path=$tmp/bad
APP_ROOT www.bad.example source=configured path=$tmp/bad
APP_ROOT good.example source=configured path=$tmp/good
APP_ROOT parent.example source=configured path=$tmp/parent/site
APP_ROOT transport.example source=configured path=$tmp/transport
FRONT https://bad.example/ via 192.0.2.1:443 => curl: (52) Empty reply from server HTTP 000
BACKEND http://bad.example/ via 127.0.0.1:8080 => HTTP 403 remote=127.0.0.1
BACKEND http://www.bad.example/ via 127.0.0.1:8080 => HTTP 403 remote=127.0.0.1
BACKEND http://good.example/ via 127.0.0.1:8080 => HTTP 403 remote=127.0.0.1
BACKEND http://parent.example/ via 127.0.0.1:8080 => HTTP 403 remote=127.0.0.1
FRONT https://transport.example/ via 192.0.2.1:443 => curl: (52) Empty reply from server HTTP 000
## INCIDENT — WEB / PHP / DB ERROR LOGS
APP_LOG /var/www/httpd-logs/bad.example.error.log routing_signals=0 missing_table_signals=0 missing_script_signals=0 permission_signals=253 (sampled)
EOF
# Production collection does not enable errexit; expected nonzero probes are facts.
set +e
audit_fs_evidence "$tmp/report" > "$tmp/output"
rc=$?
set -e
cat "$tmp/output"
test "$rc" = 0
grep -F 'FS_FACT domain=bad.example root_has_no_execute_bits=yes mode=644' "$tmp/output"
grep -E 'FS_ACCESS domain=bad\.example .*exit=0 traverse=no .*first_blocked_path=' "$tmp/output"
grep -F "first_blocked_path=$tmp/bad" "$tmp/output"
grep -F "first_blocked_path=$tmp/parent" "$tmp/output"
grep -E 'FS_ACCESS domain=good\.example .*exit=0 traverse=yes .*htaccess=readable' "$tmp/output"
grep -F 'FS_SHARED domain=www.bad.example evidence_domain=bad.example' "$tmp/output"
if grep -F 'FS_SITE domain=transport.example' "$tmp/output"; then exit 1; fi
if grep -F 'FS_FACT domain=good.example' "$tmp/output"; then exit 1; fi
grep -F 'FS_COVERAGE checked=3 skipped=0' "$tmp/output"
test "$(stat -c %a "$tmp/bad")" = 644
test "$(stat -c %a "$tmp/parent")" = 700
echo "PASS: missing execute bits, ancestor denial, legitimate 403, alias deduplication, 000 isolation and read-only checks"
