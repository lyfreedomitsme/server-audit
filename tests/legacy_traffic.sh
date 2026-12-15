#!/usr/bin/env bash
# No network or service changes; only synthetic access logs.
set -e
cd "$(dirname "$0")/.."
bash -n server_audit.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed '/^main_audit() {/,$d' server_audit.sh > "$tmp/functions.sh"
source "$tmp/functions.sh"
set -e
if (set -u; a=(); : "${a[@]}") 2>/dev/null; then
  test "$AUDIT_BASH_MODE" = nounset
else
  test "$AUDIT_BASH_MODE" = legacy-empty-array-compat
fi
empty=()
for x in "${empty[@]}"; do exit 1; done
for i in $(seq 1 60); do
  printf '192.0.2.%s - - [15/Dec/2026:16:00:00 +0300] "GET /viewforum.php?token=private HTTP/1.1" 200 100 "-" "Mozilla/5.0 (Windows NT 6.1) Chrome/89.0.4382.0 Safari/537.36"\n' "$i"
done > "$tmp/access"
printf '%s\n' '198.51.100.1 - - [15/Dec/2026:16:00:01 +0300] "GET / HTTP/1.1" 200 100 "-" "Googlebot"' >> "$tmp/access"
traffic=$(audit_access_sample < "$tmp/access")
grep -Fq 'parsed=61 unparsed=0' <<< "$traffic"
grep -Fq 'DISTRIBUTED_BROWSER_SIGNAL groups=1 requests=60/61' <<< "$traffic"
grep -Fq 'BROWSER_PROFILE 60 unique_ips=60 dynamic=60 Chrome/89.0.4382.0 os=Windows' <<< "$traffic"
grep -Fq 'ENDPOINT 60 forum/viewforum.php' <<< "$traffic"
grep -Fq 'SEARCH_UA Googlebot 1 (unverified)' <<< "$traffic"
if grep -Fq private <<< "$traffic"; then exit 1; fi
echo 'PASS: legacy mode, distributed browser flood, forum endpoints, query privacy'
