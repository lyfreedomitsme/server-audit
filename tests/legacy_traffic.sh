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
if (set -u; a=(); : "") 2>/dev/null; then :; fi
