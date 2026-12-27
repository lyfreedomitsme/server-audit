#!/usr/bin/env bash
#
# server_audit.sh — диагностика сервера, HMAC-метки секретов и проверяемая очистка Termbin.
#
# Определяет, что установлено на сервере (веб-сервер, БД, панель управления,
# Docker, WireGuard и т.д.), проверяет ресурсы/логи/статус только для того,
# что реально найдено, и в конце печатает в терминал ОДИН структурированный
# текстовый отчёт, готовый для передачи нейросети или инженеру поддержки.
#
# Пока идёт сбор, в терминал выводятся только короткие пометки прогресса
# ("[*] проверяю ..."), чтобы было видно, что скрипт не завис. Сами данные
# показываются один раз — цельным блоком в самом конце.
#
# Скрипт НИЧЕГО не сохраняет на диск сервера: все промежуточные файлы —
# временные, удаляются при штатном выходе и обрабатываемых сигналах.
#
# Запуск:
#   bash server_audit.sh
#   sudo bash server_audit.sh      (рекомендуется — часть проверок требует root)
#
# Переменные окружения:
#   SKIP_NET=1   — пропустить внешние сетевые проверки (ping/traceroute/curl),
#                  полезно на серверах с ограниченным исходящим трафиком.
#
# Отчёт автоматически прогоняется через фильтр, вырезающий похожие на пароли/
# токены/приватные ключи значения (см. redact_file ниже). Это защита "на
# всякий случай", а не гарантия — перед тем как отправлять отчёт куда-то за
# пределы своей команды, всё равно пробегитесь по нему глазами.

# Bash 4.2/4.3 can treat an initialized empty array as unset under nounset.
# Feature-test rather than disable strict checking on modern Bash.
set -o pipefail
if (set -u; audit_empty_array=(); : "${audit_empty_array[@]}") 2>/dev/null; then
  set -u
  AUDIT_BASH_MODE=nounset
else
  set +u
  AUDIT_BASH_MODE=legacy-empty-array-compat
fi
# Без -e: часть проверок ожидаемо возвращает ненулевой код (нет пакета,
# сервис не запущен и т.д.), и это не должно останавливать сбор остальной
# диагностики.

# Прогресс во время сбора печатаем в реальный терминал через fd 3 — основной
# stdout в это время уводится в буфер (см. main_audit ниже) и наружу не идёт.
exec 3>&2
export LC_ALL=C
umask 077

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Скрипт запущен не от root — часть проверок (auth.log, sshd -T, iptables и т.д.) будет пропущена или неполной." >&2
  echo "    Рекомендуется: sudo bash $0" >&2
  echo >&2
fi

has() { command -v "$1" >/dev/null 2>&1; }

# Проверка "сервис запущен" с деградацией по init-системам:
# systemd -> OpenRC -> SysV service -> просто по имени процесса.
svc_active() {
  local name="$1"
  if audit_systemd; then
    systemctl is-active "$name" >/dev/null 2>&1
  elif has rc-service; then
    rc-service "$name" status 2>/dev/null | grep -q started
  elif has service; then
    service "$name" status >/dev/null 2>&1
  else
    pgrep -x "$name" >/dev/null 2>&1
  fi
}
sep() {
  echo "[*] $1..." >&3
  echo; echo "===================================================="; echo "## $1"; echo "===================================================="
}

# Выполняет команду, переданную одной строкой (могут быть пайпы/редиректы).
# Строка всегда задаётся статически внутри этого скрипта, а не приходит
# извне — поэтому использование bash -c здесь безопасно (нет внешнего ввода).
run() { echo "--- \$ $* ---"; audit_cmd bash -c "$*" 2>&1; echo; }

# ---------- Фильтр секретов ----------
# Вырезает из готового отчёта значения, похожие на пароли/токены/ключи,
# которые теоретически могли попасть в crontab, логи ошибок или вывод
# докер-контейнеров.
redact_file() {
  local src="$1" dst="$2"
  # Python is optional: the conservative previous filter is always available.
  # Never show the raw report or leave a partially written output on failure.
  if has python3 && redact_file_hmac "$src" "$dst" 2>/dev/null; then
    return 0
  fi
  # Rewrite from the original, not partially processed output.
  {
    printf '%s\n' '[SECRET MODE] Masking only; comparison unavailable (Python 3 missing or failed).'
    redact_file_mask_only "$src"
  } > "$dst"
}

redact_file_hmac() (
  ulimit -c 0 2>/dev/null || true
  # The random key is generated inside Python and never travels via process
  # arguments, environment, files, network, or report. One key per invocation.
  python3 -I -S - "$1" "$2" <<'PYTHON_SECRET_FILTER'
import hashlib
import hmac
import json
import os
import re
import sys
from urllib.parse import unquote, unquote_plus

key = os.urandom(32)
# 96 bits is ample for matching a bounded log report. Tags are intentionally
# unlinkable between independent audits and are NOT password verifiers.
existing_marker = re.compile(r"\[REDACTED(?:[ _][A-Z0-9_ ]+)?\]")
existing_tag = re.compile(r"\[SECRET:[0-9a-fA-F]{24}\]")

def emit_tag(value):
    if not value:
        return "[REDACTED_EMPTY]"
    if existing_marker.fullmatch(value):
        return value
    if existing_tag.fullmatch(value):
        return "[REDACTED_EXISTING_TAG]"
    if value in ("(hidden)", "(none)"):
        return "[REDACTED]"
    result = "[SECRET:" + hmac.new(
        key, value.encode("utf-8", "surrogateescape"), hashlib.sha256
    ).hexdigest()[:24] + "]"
    return result

secret_name = (
    r"(?:[a-z0-9_.-]*[_-])?"
    r"(?:password|passwd|pwd|pass|passphrase|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?id|"
    r"session[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"authorization|credential(?:s)?|requirepass|key|dbpass|dbpassword|"
    r"mysqlpwd|mysql_pwd|secretaccesskey|cookie|set-cookie|proxy-authorization)"
)
secret_field = re.compile(r"^(?:" + secret_name + r")$", re.I)
double = r'"(?:\\.|[^"\\])*"'
single = r"'(?:\\.|[^'\\])*'"
# Malformed quoted values: redact to end of line rather than leaking a suffix.
bare = r"[^\s,;}\"'<>]+"
value_re = r"(?:" + double + "|" + single + "|" + bare + r"|[\"'][^\r\n]*)"
field = re.compile(
    r"(?<![a-z0-9_.?&\[-])(?P<prefix>(?P<name>[\"']?" + secret_name
    + r"[\"']?)[ \t]*[:=][ \t]*)(?P<value>" + value_re + ")", re.I
)
php_define = re.compile(
    r"(?P<prefix>\bdefine[ \t]*\([ \t]*[\"']" + secret_name
    + r"[\"'][ \t]*,[ \t]*)(?P<value>" + value_re + ")", re.I
)
directive = re.compile(
    r"(?P<prefix>(?<!\S)(?:requirepass|masterauth|AuthBasicPassword|"
    r"auth_password|smtp_password|proxy_password)[ \t]+)(?P<value>"
    + value_re + ")", re.I
)
long_arg = re.compile(
    r"(?P<prefix>--(?:password|passwd|passphrase|token|api[-_]key|secret|"
    r"client[-_]secret)[ \t]+)(?P<value>" + value_re + ")", re.I
)
mysql_arg = re.compile(r"(?P<prefix>(?<!\S)-p)(?P<value>" + value_re + ")")
redis_arg = re.compile(r"(?P<prefix>(?<!\S)-a[ \t]+)(?P<value>" + value_re + ")")
curl_user = re.compile(r"(?P<prefix>(?<!\S)(?:-u|--user)[ \t]+)(?P<value>" + value_re + ")")
uri_auth = re.compile(r'([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s"<>]+)@')
query = re.compile(r'([?&])([a-zA-Z0-9_.%+~-]+)=([^\s&"<>]*)')
header = re.compile(
    r"(?<![a-z0-9_.?&\[-])(?P<prefix>(?P<name>[\"']?(?:Authorization|"
    r"Proxy-Authorization|Cookie|Set-Cookie|X-API-Key)[\"']?)[ \t]*:[ \t]*)"
    r"(?P<value>" + double + "|" + single + r"|[^\r\n]*)", re.I
)
pem_begin = re.compile(r"-----BEGIN [A-Za-z0-9 -]*PRIVATE KEY-----")
pem_end = re.compile(r"-----END [A-Za-z0-9 -]*PRIVATE KEY-----")
wg_key = re.compile(r"(?P<prefix>(?:private key|preshared key):[ \t]*)(?P<value>[^\r\n]+)", re.I)
auth_scheme = re.compile(r"(?i)(Bearer|Basic)[ \t]+([A-Za-z0-9_.+/=-]{10,})")
known_tokens = [
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}"),
    re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{15,}|npm_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{30,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
]
telegram = re.compile(r"(bot)([0-9]{6,}:[A-Za-z0-9_-]{25,})")

def unwrap(raw, json_value=False):
    # Strip only balanced outer quotes. Decode JSON escapes when the syntax
    # explicitly indicates JSON. Do not evaluate shell/PHP expressions.
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        if json_value and raw[0] == '"':
            try:
                data = json.loads(raw)
                if isinstance(data, str):
                    return data, raw[0]
            except (ValueError, TypeError):
                pass
        return raw[1:-1], raw[0]
    return raw, ""

def field_value(match):
    prefix = match.group("prefix")
    name = match.groupdict().get("name") or ""
    name = name.strip("\"'").lower()
    raw = match.group("value")
    is_json = bool(match.groupdict().get("name", "").startswith('"') and ":" in prefix)
    value, quote = unwrap(raw, is_json)
    if name in ("cookie", "set-cookie"):
        tag = "[REDACTED]"
    elif name in ("authorization", "proxy-authorization"):
        parts = value.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("bearer", "basic"):
            tag = parts[0] + " " + emit_tag(parts[1])
        else:
            tag = emit_tag(value)
    else:
        tag = emit_tag(value)
    return prefix + quote + tag + quote

def uri_value(match):
    userinfo = match.group(2)
    if ":" in userinfo:
        _, password = userinfo.split(":", 1)
        return match.group(1) + "[REDACTED]:" + emit_tag(unquote(password, errors="surrogateescape")) + "@"
    return match.group(1) + emit_tag(unquote(userinfo, errors="surrogateescape")) + "@"

def query_value(match):
    name = unquote_plus(match.group(2))
    if secret_field.fullmatch(name):
        return match.group(1) + match.group(2) + "=" + emit_tag(unquote_plus(match.group(3), errors="surrogateescape"))
    return match.group(1) + "[REDACTED_QUERY]"

def curl_value(match):
    value, quote = unwrap(match.group("value"))
    if ":" in value:
        _, value = value.split(":", 1)
    return match.group("prefix") + quote + emit_tag(value) + quote

def redact(line):
    # Collect matches on the ORIGINAL text. The leftmost outer match wins;
    # once masked, its contents are never parsed again. This prevents a
    # password containing ?x=y, a URL, or a token-shaped substring from
    # getting modified before its fingerprint is computed.
    rules = [
        (header, field_value),
        (php_define, field_value),
        (directive, field_value),
        (long_arg, field_value),
        (uri_auth, uri_value),
        (query, query_value),
        (wg_key, field_value),
        (field, field_value),
        (auth_scheme, lambda m: m.group(1) + " " + emit_tag(m.group(2))),
        (telegram, lambda m: m.group(1) + emit_tag(m.group(2))),
        (existing_tag, lambda m: "[REDACTED_EXISTING_TAG]"),
    ]
    if re.search(r"\b(?:mysql|mysqldump|mariadb|mariadb-dump)\b", line):
        rules.append((mysql_arg, field_value))
    if re.search(r"\bredis-cli\b", line):
        rules.append((redis_arg, field_value))
    if re.search(r"\bcurl\b", line):
        rules.append((curl_user, curl_value))
    rules.extend((pattern, lambda m: emit_tag(m.group(0))) for pattern in known_tokens)
    matches = []
    for priority, (pattern, replace) in enumerate(rules):
        for match in pattern.finditer(line):
            matches.append((match.start(), priority, match.end(), match, replace))
    matches.sort(key=lambda item: (item[0], item[1]))
    cursor = 0
    parts = []
    for start, _, end, match, replace in matches:
        if start < cursor:
            continue
        parts.append(line[cursor:start])
        parts.append(replace(match))
        cursor = end
    parts.append(line[cursor:])
    return "".join(parts)

with open(sys.argv[1], "r", encoding="utf-8", errors="surrogateescape") as source, \
     open(sys.argv[2], "w", encoding="utf-8", errors="surrogateescape") as target:
    target.write("[SECRET MODE] HMAC-SHA256 tags: equal values match within this report only; not a validity check.\n")
    skip = False
    for line in source:
        if pem_begin.search(line):
            target.write("[REDACTED PRIVATE KEY BLOCK]\n")
            skip = not bool(pem_end.search(line))
            continue
        if pem_end.search(line):
            skip = False
            continue
        if not skip:
            # Preserve original line ending; patterns should not swallow it.
            text = line.rstrip("\r\n")
            text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", text)
            target.write(redact(text) + line[len(line.rstrip("\r\n")):])
PYTHON_SECRET_FILTER
)

redact_file_mask_only() {
  local src="$1"
  # Match named fields in ENV, INI, YAML, JSON and common config formats.
  # Quoted strings (including escapes) must be handled before bare values.
  local secret_name='([a-z0-9_.-]*[_-])?(password|passwd|pwd|pass|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?id|session[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|authorization|credential(s)?|requirepass|key|dbpass|dbpassword|mysqlpwd|mysql_pwd|secretaccesskey)'
  local prefix="((^|[^a-zA-Z0-9_.-])[\"']?${secret_name}[\"']?[[:space:]]*[:=][[:space:]]*)"
  local dq='"([^"\\]|\\.)*"'
  local sq="'([^'\\\\]|\\\\.)*'"
  local bare="[^[:space:],;}\"'<>]+"
  # Strip private-key blocks first; a log can embed the entire PEM on one line.
  # Keep diagnostic lines outside the block and do not depend on Python.
  LC_ALL=C tr '\000-\010\013-\037\177' ' ' < "$src" | awk '
    /-----BEGIN [A-Za-z0-9 -]*PRIVATE KEY-----/ {
      print "[REDACTED PRIVATE KEY BLOCK]"
      skip=($0 !~ /-----END [A-Za-z0-9 -]*PRIVATE KEY-----/)
      next
    }
    /-----END [A-Za-z0-9 -]*PRIVATE KEY-----/ {skip=0; next}
    skip {next}
    {print}
  ' | sed -E \
    -e "s/${prefix}${dq}/\\1\"[REDACTED]\"/gI" \
    -e "s/${prefix}${sq}/\\1'[REDACTED]'/gI" \
    -e "s/${prefix}${bare}/\\1[REDACTED]/gI" \
    -e "s/(define[[:space:]]*\\([[:space:]]*[\"']${secret_name}[\"'][[:space:]]*,[[:space:]]*)(${dq}|${sq})/\\1'[REDACTED]'/gI" \
    -e "s/((^|[[:space:]])(requirepass|masterauth|AuthBasicPassword|auth_password|smtp_password|proxy_password)[[:space:]]+)(${dq}|${sq}|${bare})/\\1[REDACTED]/gI" \
    -e "s/(--(password|passwd|passphrase|token|api[-_]key|secret|client[-_]secret)[[:space:]]+)(${dq}|${sq}|${bare})/\\1[REDACTED]/gI" \
    -e "/\\b(mysql|mysqldump|mariadb|mariadb-dump)\\b/ s/(^|[[:space:]])-p(${dq}|${sq}|${bare})/\\1-p[REDACTED]/g" \
    -e "/\\bredis-cli\\b/ s/(^|[[:space:]])-a[[:space:]]+(${dq}|${sq}|${bare})/\\1-a [REDACTED]/g" \
    -e "/\\bcurl\\b/ s/(^|[[:space:]])(-u|--user)[[:space:]]+(${dq}|${sq}|${bare})/\\1\\2 [REDACTED]/g" \
    -e 's#([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@[:space:]"<>]+@#\1[REDACTED]@#g' \
    -e 's#([?&])[a-zA-Z0-9_.%+~-]+=[^[:space:]&"<>]*#\1[REDACTED_QUERY]#g' \
    -e "s/([\"']?(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key)[\"']?[[:space:]]*:[[:space:]]*).*/\\1[REDACTED]/gI" \
    -e 's/(Bearer[[:space:]]+|Basic[[:space:]]+)[A-Za-z0-9_.+\/=-]{10,}/\1[REDACTED]/gI' \
    -e 's/gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}/[REDACTED_GITHUB_TOKEN]/g' \
    -e 's/(AKIA|ASIA)[0-9A-Z]{16}/[REDACTED_AWS_KEY]/g' \
    -e 's/(sk|rk)_(live|test)_[A-Za-z0-9]{12,}/[REDACTED_PAYMENT_KEY]/g' \
    -e 's/(sk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,})/[REDACTED_API_KEY]/g' \
    -e 's/xox[baprs]-[A-Za-z0-9-]{15,}|npm_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{30,}/[REDACTED_TOKEN]/g' \
    -e 's/bot[0-9]{6,}:[A-Za-z0-9_-]{25,}/bot[REDACTED]/g' \
    -e 's/(private key:[[:space:]]*|preshared key:[[:space:]]*)[^[:space:]].*/\1[REDACTED]/gI' \
    -e 's/eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/[REDACTED_JWT]/g'
}

# ---------- Incident diagnostics (also works with panel-installed binaries) ----------
# Only read state/config metadata. No restarts, enable/disable, installs, tuning,
# cache removal, or SWAP changes. Never evaluate a string taken from a config.
audit_cmd() {
  if has timeout; then timeout -k 2s "${AUDIT_TIMEOUT}s" "$@"; else printf "[!] Command skipped: timeout unavailable (%s)\n" "$1" >&2; return 125; fi
}
audit_exec() {
  printf '%s' '--- $'; printf ' %q' "$@"; printf ' ---\n'
  audit_cmd "$@"; local rc=$?
  [ "$rc" -eq 0 ] || echo "[exit=$rc]"
  return 0
}
audit_bin() {
  local candidate
  for candidate in "$@"; do
    if has "$candidate"; then command -v "$candidate"; return 0; fi
  done
  return 1
}
audit_number() {
  local value="$1" default="$2" max="$3"
  if [[ "$value" =~ ^[0-9]{1,5}$ ]] && (( 10#$value >= 1 && 10#$value <= max )); then
    echo "$((10#$value))"
  else echo "$default"; fi
}
AUDIT_TIMEOUT=$(audit_number "${AUDIT_TIMEOUT:-12}" 12 120)
AUDIT_PACKAGE_TIMEOUT=$(audit_number "${AUDIT_PACKAGE_TIMEOUT:-30}" 30 120)
AUDIT_HISTORY_DAYS=$(audit_number "${AUDIT_HISTORY_DAYS:-7}" 7 90)
AUDIT_LOG_LINES=$(audit_number "${AUDIT_LOG_LINES:-20}" 20 100)
AUDIT_MAX_SITES=$(audit_number "${AUDIT_MAX_SITES:-60}" 60 100)
AUDIT_HTTP_BUDGET=$(audit_number "${AUDIT_HTTP_BUDGET:-300}" 300 900)
AUDIT_HTTP_TIMEOUT=$(audit_number "${AUDIT_HTTP_TIMEOUT:-8}" 8 30)
AUDIT_PANEL_TIMEOUT=$(audit_number "${AUDIT_PANEL_TIMEOUT:-10}" 10 30)
AUDIT_PANEL_BUDGET=$(audit_number "${AUDIT_PANEL_BUDGET:-120}" 120 300)
AUDIT_MAX_FILES=$(audit_number "${AUDIT_MAX_FILES:-20}" 20 100)
AUDIT_BOT_FILES=$(audit_number "${AUDIT_BOT_FILES:-12}" 12 60)
AUDIT_BOT_LINES=$(audit_number "${AUDIT_BOT_LINES:-10000}" 10000 10000)
# Full collected/redacted report by default. Explicit positive cap is opt-in.
AUDIT_REPORT_LINES=${AUDIT_REPORT_LINES:-0}
if [ "$AUDIT_REPORT_LINES" != 0 ]; then AUDIT_REPORT_LINES=$(audit_number "$AUDIT_REPORT_LINES" 8000 20000); fi
AUDIT_MODE=${AUDIT_MODE:-auto}
AUDIT_FOCUS=${AUDIT_FOCUS:-}
if [[ ! "$AUDIT_MODE" =~ ^(quick|auto|deep)$ ]]; then echo "AUDIT_MODE must be quick, auto or deep" >&2; exit 2; fi
if [ -n "$AUDIT_FOCUS" ] && [[ ! "$AUDIT_FOCUS" =~ ^(ipc|web|database|resources|disk|network|history|ssh|tls|packages|docker)(,(ipc|web|database|resources|disk|network|history|ssh|tls|packages|docker))*$ ]]; then echo "Invalid AUDIT_FOCUS" >&2; exit 2; fi
if [ "$AUDIT_MODE" = quick ] && [ -n "$AUDIT_FOCUS" ]; then echo "AUDIT_FOCUS requires auto or deep mode" >&2; exit 2; fi
adapt_budget_default=90; adapt_commands_default=36; adapt_modules_default=7
if [ "$AUDIT_MODE" = deep ]; then adapt_budget_default=180; adapt_commands_default=60; adapt_modules_default=11; fi
AUDIT_ADAPT_BUDGET=$(audit_number "${AUDIT_ADAPT_BUDGET:-$adapt_budget_default}" "$adapt_budget_default" 300)
AUDIT_ADAPT_TIMEOUT=$(audit_number "${AUDIT_ADAPT_TIMEOUT:-8}" 8 20)
AUDIT_ADAPT_MAX_COMMANDS=$(audit_number "${AUDIT_ADAPT_MAX_COMMANDS:-$adapt_commands_default}" "$adapt_commands_default" 80)
AUDIT_ADAPT_MAX_MODULES=$(audit_number "${AUDIT_ADAPT_MAX_MODULES:-$adapt_modules_default}" "$adapt_modules_default" 11)
AUDIT_DOMAIN="${AUDIT_DOMAIN:-}"
audit_domain_ok() {
  # HTTP Host/SNI needs an actual DNS hostname, not a wildcard, literal IP,
  # placeholder, regex server_name or path. IDNs use their ASCII punycode form.
  [[ "$1" =~ ^([[:alnum:]]([[:alnum:]-]{0,61}[[:alnum:]])?\.)+[[:alnum:]]([[:alnum:]-]{0,61}[[:alnum:]])?$ &&
     ! "$1" =~ ^[0-9]+(\.[0-9]+){3}$ && ${#1} -le 253 ]]
}
if [ -n "$AUDIT_DOMAIN" ] && ! audit_domain_ok "$AUDIT_DOMAIN"; then
  echo "[!] AUDIT_DOMAIN invalid; use a hostname without scheme, path or port." >&2
  exit 2
fi
AUDIT_DOMAIN=${AUDIT_DOMAIN,,}
AUDIT_PATH="${AUDIT_PATH:-}"
AUDIT_APP_SITES=$(audit_number "${AUDIT_APP_SITES:-10}" 10 30)

audit_site_order() {
  # Read rows "primary name", "alias name", "target name". Deduplicate,
  # put explicit target first, then primary vhosts and shallower names.
  local role name priority labels
  while read -r role name; do
    name=${name%;}
    name=${name#\"}; name=${name%\"}
    name=${name%.}; name=${name,,}
    audit_domain_ok "$name" || continue
    printf '%s %s\n' "$role" "$name"
  done | awk '
    {p=($1=="target"?0:($1=="primary"?1:2)); if(!($2 in rank)||p<rank[$2])rank[$2]=p}
    END{
      for(d in rank) {
        if(d ~ /^www\./ && substr(d,5) in rank && rank[substr(d,5)] > rank[d])
          rank[substr(d,5)]=rank[d]==0?1:rank[d]
      }
      for(d in rank){tmp=d; labels=gsub(/\./,".",tmp); printf "%d\t%d\t%s\n",rank[d],labels,d}
    }' | sort -t $'\t' -k1,1n -k2,2n -k3,3 | cut -f3
}
audit_nginx_site_records() {
  awk '$2=="server_name" {
    found=0
    for(i=3;i<=NF;i++){
      n=$i; ending=(n~/;/); sub(/;.*/,"",n); gsub(/"/,"",n)
      if(n ~ /^[[:alnum:]][[:alnum:].-]*\.[[:alnum:].-]+$/ && n !~ /^[0-9.]+$/)
        print (found++==0?"primary":"alias"),n
      if(ending)break
    }
  }'
}
audit_apache_site_records() {
  awk '{
    for(i=1;i<NF;i++){
      if($i=="namevhost"){print "primary",$(i+1);next}
      if($i=="default" && $(i+1)=="server" && i+2<=NF){print "primary",$(i+2);next}
      if($i=="alias"){print "alias",$(i+1);next}
      if($i=="wild" && $(i+1)=="alias")next
    }
    if(NF>=3 && $NF ~ /^\(\/.*:[0-9]+\)$/)print "primary",$(NF-1)
  }'
}
audit_ols_site_records() {
  awk 'tolower($1)=="map" {
    n=0; for(i=3;i<=NF;i++){m=split($i,a,",");for(j=1;j<=m;j++)if(a[j]!="")print (n++==0?"primary":"alias"),a[j]}
  }
  tolower($1)=="vhdomain" {print "primary",$2}
  tolower($1)=="vhaliases" {for(i=2;i<=NF;i++){m=split($i,a,",");for(j=1;j<=m;j++)if(a[j]!="")print "alias",a[j]}}'
}

audit_detect() {
  NGINX_BIN=$(audit_bin /www/server/nginx/sbin/nginx nginx /usr/sbin/nginx || true)
  APACHE_BIN=$(audit_bin /www/server/apache/bin/apachectl /usr/local/apache/bin/apachectl /usr/sbin/apachectl apache2ctl apachectl || true)
  OLS_BIN=$(audit_bin /usr/local/lsws/bin/openlitespeed /usr/local/lsws/bin/lshttpd openlitespeed lshttpd || true)
  MYSQLADMIN_BIN=$(audit_bin /www/server/mysql/bin/mysqladmin /www/server/mysql/bin/mariadb-admin mariadb-admin mysqladmin || true)
  AUDIT_CURL_MODE=unavailable
  if has curl; then
    AUDIT_CURL_MODE=direct-only
    if audit_cmd curl -q --connect-to 'example.invalid:80:127.0.0.1:80' --version >/dev/null 2>&1; then
      AUDIT_CURL_MODE=connect-to
    elif audit_cmd curl -q --resolve 'example.invalid:80:127.0.0.1' --version >/dev/null 2>&1; then
      AUDIT_CURL_MODE=resolve
    fi
  fi
}
audit_systemd() {
  has systemctl && [ -d /run/systemd/system ]
}
audit_boot_history() {
  sep "INCIDENT — BOOT HISTORY / OOM / BEFORE AND AFTER REBOOT"
  audit_exec date -u
  audit_exec uptime
  [ -r /proc/sys/kernel/random/boot_id ] && audit_exec cat /proc/sys/kernel/random/boot_id
  if has last; then audit_cmd last -x -F -n 16 2>&1; fi
  if has journalctl; then
    audit_exec journalctl --list-boots --no-pager
    local boot data rc
    for boot in 0 -1; do
      echo "--- kernel OOM/errors, boot=$boot ---"
      data=$(audit_cmd journalctl -k -b "$boot" -n 12000 --since "-${AUDIT_HISTORY_DAYS} days" --no-pager -o short-iso 2>&1); rc=$?
      if [ "$rc" -ne 0 ]; then printf '%s\n' "$data" | tail -n 6; echo "[!] boot $boot unavailable / incomplete (exit=$rc)"; continue; fi
      printf '%s\n' "$data" | awk '
        /oom-kill:constraint=|Out of memory: Killed process|Memory cgroup out of memory|invoked oom-killer|oom_reaper|segfault|I\/O error|EXT4-fs error|XFS.*error/ { print }
      ' | tail -n 65
      echo "OOM kills in retained window (last up to 12000 kernel lines; victim != memory culprit):"
      printf '%s\n' "$data" | sed -nE 's/.*Killed process [0-9]+ \(([^)]+)\).*/\1/p' | sort | uniq -c | sort -nr | head -n 15
      # Kernel OOM task table exposes the overall memory pressure and actual
      # victims. Capture only the most recent event and cap the context.
      printf '%s\n' "$data" | awk '
        /invoked oom-killer/ { n=0; capture=1 }
        capture && n<200 { lines[++n]=$0 }
        /Out of memory: Killed process|Memory cgroup out of memory: Killed process/ { capture=0; last=n; for(i=1;i<=last;i++) saved[i]=lines[i] }
        END { if(last){print "--- most recent OOM context (up to 200 lines) ---"; for(i=1;i<=last;i++) if(i<=10 || i>last-50 || saved[i] ~ /Mem-Info|anon|free:|slab|Killed process|oom-kill:/) print saved[i]} }
      ' | cut -c1-1200 | tail -n 75
      echo "--- system errors, boot=$boot ---"
      audit_cmd journalctl -b "$boot" -p err --since "-${AUDIT_HISTORY_DAYS} days" -n 30 --no-pager -o short-iso 2>&1 | cut -c1-1200
    done
  else echo "journalctl unavailable; previous boot may only exist in rotated syslog."; fi
  echo "--- retained historical resource files (atop/sysstat, metadata only) ---"
  for f in /var/log/atop/atop_* /var/log/sysstat/sa[0-9]* /var/log/sa/sa[0-9]*; do
    [ -f "$f" ] && stat -c '%y %s %n' "$f"
  done | sort -r | head -n 12
  echo "--- dmesg (current boot only) ---"
  audit_cmd dmesg -T 2>&1 | grep -iE 'oom|out of memory|killed process|denied|not permitted|I/O error|nf_conntrack.*table full' | tail -n 25
  echo "--- retained plain-text system logs (bounded fallback; may be historical, syslog timestamps may lack year) ---"
  local syslog
  for syslog in /var/log/messages /var/log/messages.1 /var/log/syslog /var/log/syslog.1 /var/log/kern.log /var/log/kern.log.1; do
    [ -r "$syslog" ] && [ -f "$syslog" ] || continue
    audit_cmd tail -n 1500 "$syslog" | awk -v f="$syslog" 'tolower($0) ~ /out of memory|oom-kill|killed process|i\/o error|nf_conntrack.*table full|failed to start.*(apache|httpd|nginx|mariadb|mysql|php)|ah00023|ah01760/ {print "SYSLOG " f " " $0}' | tail -n 15 | cut -c1-800
  done
}
audit_service_inventory() {
  sep "INCIDENT — SERVICES / AUTOSTART / RESTART HISTORY"
  local units=() u state enabled boot data
  if audit_systemd; then
    audit_exec systemctl --failed --no-pager
    # Include inactive/disabled installed units, not merely running services.
    mapfile -t units < <(
      { audit_cmd systemctl list-units --type=service --all --no-legend --plain 2>/dev/null; audit_cmd systemctl list-unit-files --type=service --no-legend 2>/dev/null; } |
      awk '$1 ~ /^(nginx|httpd|apache2|lshttpd|openlitespeed|lsws|litespeed|php.*fpm|mysql|mysqld|mariadb|postgresql|redis|mongod|docker|containerd|caddy|haproxy|traefik|bt|bt-panel|btpanel|ssh|sshd|fail2ban|site_total|lscpd|cyberpanel|hestia|vesta|ispmgr|mgr5|fastpanel|directadmin|sw-cp-server|plesk|cpanel|cpsrvd|webmin|virtualmin|cloudpanel|keyhelp)([-@._0-9a-z]*)\.service$/ {print $1}' |
      sort -u | head -n 60
    )
    for u in "${units[@]}"; do
      # An uninstantiated template cannot have live process/state properties.
      [[ "$u" != *@.service ]] || continue
      echo "--- $u ---"
      state=$(audit_cmd systemctl show "$u" --no-pager -p LoadState -p ActiveState -p SubState -p UnitFileState -p Result -p ExecMainStatus -p NRestarts -p ActiveEnterTimestamp -p InactiveEnterTimestamp -p FragmentPath -p MemoryCurrent -p MemoryPeak -p MemoryMax -p TasksCurrent -p TasksMax 2>&1)
      printf '%s\n' "$state" | sed -E 's/^(MemoryCurrent|MemoryPeak|TasksCurrent)=18446744073709551615$/\1=unavailable/; s/^(MemoryMax|TasksMax)=18446744073709551615$/\1=unlimited-or-unavailable/'
      if grep -qx 'SubState=auto-restart' <<< "$state"; then
        printf 'SERVICE_FINDING %s auto-restart loop; check exit status and startup logs (may not appear in systemctl --failed)\n' "$u"
      elif grep -qx 'ActiveState=failed' <<< "$state"; then
        printf 'SERVICE_FINDING %s failed; check exit status and startup logs\n' "$u"
      fi
      enabled=$(audit_cmd systemctl is-enabled "$u" 2>&1 | tail -n 1)
      echo "is-enabled: $enabled"
      if [ "$enabled" = disabled ] && grep -qx 'ActiveState=active' <<< "$state"; then
        echo "[!] running but disabled: not configured for direct autostart; dependencies or panel may still start it."
      elif [ "$enabled" = disabled ] && grep -qx 'ActiveState=inactive' <<< "$state"; then
        echo "[!] inactive and disabled (may be intentional; compare with configured upstreams)."
      fi
      case "$u" in httpd.service|apache2.service|nginx.service|lshttpd.service|mysql.service|mysqld.service|mariadb.service|php*fpm*.service)
        for boot in 0 -1; do
          echo "recent lifecycle for $u boot=$boot:"
          audit_cmd journalctl -b "$boot" -u "$u" --since "-${AUDIT_HISTORY_DAYS} days" -n 100 --no-pager -o short-iso 2>&1 |
            grep -iE 'starting|started|stopping|stopped|failed|fatal|error|oom|killed|restarting|not found|no journal|boot|permission' | tail -n 8 | cut -c1-800
        done ;;
      esac
    done
    # One journal query per boot for all discovered units, separate time windows.
    local args=()
    for u in "${units[@]}"; do [[ "$u" != *@.service ]] && args+=(-u "$u"); done
    if (("${#args[@]}")); then
      for boot in 0 -1; do
        echo "--- service lifecycle/errors boot=$boot, last ${AUDIT_HISTORY_DAYS} days (up to 3000 source lines) ---"
        audit_cmd journalctl -b "$boot" "${args[@]}" -n 3000 --since "-${AUDIT_HISTORY_DAYS} days" --no-pager -o short-iso 2>&1 |
          grep -iE 'starting|started|stopping|stopped|failed|fatal|error|oom|killed|restarting|left-over|segfault|not found|no journal|boot|permission' | tail -n 65 | cut -c1-1200
      done
    fi
  else
    echo "systemd not running or unavailable."
    if has rc-status; then audit_exec rc-status --all; fi
    if has rc-update; then audit_exec rc-update show; fi
  fi
  echo "--- SysV startup link timestamps (K=stop, S=start; mtime is not actor proof) ---"
  local f
  for f in /etc/rc[0-6].d/[KS]*; do
    [ -L "$f" ] || continue
    case "${f##*/}" in *httpd*|*apache*|*nginx*|*lsws*|*lshttpd*|*php*fpm*|*mysql*|*mariadb*) ls -ld --time-style=long-iso "$f" ;; esac
  done | head -n 45
  echo "--- Relevant processes (no raw command arguments) ---"
  ps -eo pid,ppid,user,comm,rss,etimes --sort=-rss | awk 'NR==1 || $4 ~ /nginx|httpd|apache|litespeed|lsphp|php-fpm|mysqld|mariadbd|site_total|caddy|haproxy/' | head -n 35
}
audit_history_evidence() {
  sep "INCIDENT — CHANGE EVIDENCE (safe excerpts; timestamps may be missing)"
  local f
  # Extract only tightly allowlisted commands; do not dump a user's shell history.
  for f in /root/.bash_history /root/.zsh_history; do
    [ -r "$f" ] || continue
    echo "--- $f: selected service operations only ---"
    audit_cmd awk '
      /^#[0-9]+$/ { timestamp=substr($0,2); next }
      {
        line=$0
        if(line ~ /^: [0-9]+:[0-9]+;/){timestamp=line;sub(/^: /,"",timestamp);sub(/:.*/,"",timestamp)}
        sub(/^: [0-9]+:[0-9]+;/,"",line)
        if(line ~ /^(sudo )?systemctl (start|stop|restart|reload|enable|disable|mask|unmask) ( --now |--now )?(httpd|apache2|nginx|lshttpd|lsws|openlitespeed|php[-0-9.]*-?fpm[-0-9.]*|mysql[d]?|mariadb)(\.service)?( --now)?[[:space:]]*$/ ||
           line ~ /^(sudo )?(service|\/etc\/init.d\/(httpd|nginx|apache2|lsws|mysql[d]?)) (httpd |nginx |apache2 |lsws |mysql[d]? )?(start|stop|restart|reload)[[:space:]]*$/ ||
           line ~ /^(sudo )?update-rc.d (httpd|apache2|nginx|lsws|mysql[d]?) (enable|disable|defaults|remove)[[:space:]]*$/)
          print NR ": epoch=" (timestamp?timestamp:"unknown") " " line
        timestamp=""
      }
    ' "$f" | tail -n 30
  done
  if [ -d /www/server/panel ]; then
    echo "--- aaPanel install evidence (filename, time, component only) ---"
    for f in /www/server/panel/logs/installed/*.log; do
      [ -f "$f" ] || continue
      audit_cmd awk '/--[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]+--.*\/(openlitespeed|apache|nginx)\.sh/ { match($0,/(openlitespeed|apache|nginx)\.sh/); print FILENAME ":" NR, substr($0,3,19), substr($0,RSTART,RLENGTH) }
        /Created symlink .*multi-user.target.wants\/lshttpd.service/ { print FILENAME ":" NR, "lshttpd enabled (installer evidence)" }' "$f" 2>/dev/null
    done | tail -n 30
    echo "--- aaPanel recent service actions (no request payloads/IP/cookies) ---"
    for f in /www/server/panel/logs/request/*.json; do [ -f "$f" ] && printf '%s\n' "$f"; done |
      sort | tail -n 7 | while IFS= read -r f; do
      audit_cmd awk '
        /ServiceAdmin|switch_webserver|SwitchWebServer/ && /httpd|apache|nginx|openlitespeed|lshttpd/ {
          if(match($0,/"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]+"/)) ts=substr($0,RSTART+1,RLENGTH-2); else ts="unknown"
          svc="unknown"; op="unknown"
          if(match($0,/(httpd|apache|nginx|openlitespeed|lshttpd)/)) svc=substr($0,RSTART,RLENGTH)
          if(match($0,/(restart|reload|start|stop|enable|disable)/)) op=substr($0,RSTART,RLENGTH)
          print FILENAME ":" NR, ts, svc, op, "(request, not proof of success)"
        }' "$f" 2>/dev/null
    done | tail -n 30
  fi
}
audit_sem_summary() {
  local maxa="$1" maxs="$2" per="$3" ops="$4"
  awk -v maxa="$maxa" -v maxs="$maxs" -v per="$per" -v ops="$ops" '
      NR==1 {for(i=1;i<=NF;i++){if($i=="nsems")ns=i;if($i=="uid")u=i;if($i=="otime")ot=i}next}
      ns && u && $ns ~ /^[0-9]+$/ {arrays++;total+=$ns;owners[$u]++;if(ot && $ot==0)unused[$u]++}
      END {
        if(!ns||!u){print "IPC_SEM unavailable (unrecognized procfs format)";exit}
        ap=100*arrays/maxa;sp=100*total/maxs
        printf "IPC_SEM arrays=%d/%d (%.1f%%) semaphores=%d/%d (%.1f%%) max_per_array=%s max_ops=%s\n",arrays,maxa,ap,total,maxs,sp,per,ops
        if(ap>=90||sp>=90)print "IPC_FINDING CRITICAL semaphore capacity >=90%; allocation may fail with ENOSPC even when disk has free space"
        else if(ap>=75||sp>=75)print "IPC_FINDING WARNING semaphore capacity >=75%"
        for(i=1;i<=12;i++){
          best="";n=-1;for(k in owners)if(owners[k]>n){best=k;n=owners[k]}
          if(best=="")break
          printf "IPC_SEM_OWNER uid=%s arrays=%d never_operated=%d (not proof of stale resources)\n",best,n,unused[best]+0
          delete owners[best]
        }
      }'
}
audit_ipc_pressure() {
  sep "INCIDENT — IPC / KERNEL RESOURCE LIMITS"
  echo "Current IPC namespace only; counts are snapshots. No IPC objects or kernel settings are modified."
  local semmsl semmns semopm semmni
  if [ -r /proc/sys/kernel/sem ] && [ -r /proc/sysvipc/sem ] &&
      read -r semmsl semmns semopm semmni < /proc/sys/kernel/sem &&
      [[ "$semmni" =~ ^[1-9][0-9]*$ && "$semmns" =~ ^[1-9][0-9]*$ ]]; then
    # Use procfs rather than locale/version-dependent ipcs table layout.
    audit_sem_summary "$semmni" "$semmns" "$semmsl" "$semopm" < /proc/sysvipc/sem
    if has ipcs; then
      audit_cmd ipcs -s 2>/dev/null | awk '$1~/^0x[0-9a-fA-F]+$/&&$2~/^[0-9]+$/{n[$3]++} END{for(k in n)printf "%d %s\n",n[k],k}' | sort -nr | head -n 12 | awk '{print "IPC_OWNER_NAME arrays=" $1 " owner=" $2}'
    fi
  else echo "IPC_SEM unavailable (procfs access or limits unavailable)"; fi
  local used unused limit
  if [ -r /proc/sys/fs/file-nr ] && read -r used unused limit < /proc/sys/fs/file-nr; then
    printf '%s %s %s\n' "$used" "$unused" "$limit" | awk '$3>0{p=100*($1-$2)/$3;printf "KERNEL_LIMIT file_handles=%d/%s (%.1f%%)\n",$1-$2,$3,p;if(p>=90)print "KERNEL_FINDING file handle usage >=90%"}'
  fi
  if [ -r /proc/sys/net/netfilter/nf_conntrack_count ] && [ -r /proc/sys/net/netfilter/nf_conntrack_max ]; then
    read -r used < /proc/sys/net/netfilter/nf_conntrack_count
    read -r limit < /proc/sys/net/netfilter/nf_conntrack_max
    printf '%s %s\n' "$used" "$limit" | awk '$2>0{p=100*$1/$2;printf "KERNEL_LIMIT conntrack=%d/%d (%.1f%%)\n",$1,$2,p;if(p>=90)print "KERNEL_FINDING conntrack usage >=90%; check packet drops and kernel logs"}'
  fi
  echo "--- Runtime filesystems (blocks and inodes) ---"
  audit_exec df -P /run /tmp /dev/shm
  audit_exec df -Pi /run /tmp /dev/shm
  echo "--- Apache mutex/IPC errors (bounded recent service logs; may be historical) ---"
  local f
  for f in /var/log/httpd/error_log /var/log/apache2/error.log /usr/local/apache/logs/error_log /www/server/apache/logs/error_log; do
    [ -r "$f" ] && [ -f "$f" ] || continue
    audit_cmd tail -n 300 "$f" | awk -v f="$f" '/AH00023|AH01760|[Nn]o space left on device/ {n++;if(/mutex|semaphore|AH01760|opaque_lock/)m++} END{if(n)printf "IPC_LOG source=%s enospc_or_lock_errors=%d mutex_signals=%d (last 300 lines)\n",f,n,m}'
  done
}
# Do not alert on masked kernel paths (/proc/acpi etc.) or virtual sysfs.
# Preserve real writable tmpfs (/run, /dev/shm, custom application mounts).
audit_df_warnings() {
  local kind="$1" flag="-P" threshold=90 label="filesystem"
  if [ "$kind" = inode ]; then flag="-Pi"; threshold=80; label="inode usage"; fi
  audit_cmd df -l "$flag" 2>&1 | awk -v t="$threshold" -v label="$label" '
    NR==1 {print;next}
    $5~/^[0-9]+%$/ && $5+0>=t && $6 !~ /^\/(proc|sys)(\/|$)/ {print "[!] " label " >=" t "%:",$0}'
}
audit_disk_pressure() {
  sep "INCIDENT — STORAGE / MEMORY PRESSURE"
  audit_df_warnings blocks
  audit_df_warnings inode
  if [ -r /proc/pressure/memory ]; then audit_exec cat /proc/pressure/memory; fi
  if [ -r /proc/pressure/io ]; then audit_exec cat /proc/pressure/io; fi
  audit_exec free -h
  audit_exec df -h /
  echo "--- RSS by process name (sum may double-count shared memory) ---"
  ps -eo comm=,rss= | awk '{n[$1]++; r[$1]+=$2} END{for(k in n)printf "%10.1f MiB %5d %s\n",r[k]/1024,n[k],k}' | sort -nr | head -n 20
  # Deep directory traversal belongs to the bounded adaptive disk module.
  if [ "${DEEP_DISK:-0}" = 1 ]; then echo "DISK_DEEP_REQUEST explicit DEEP_DISK=1"; fi
  echo "Directory scans deferred to the adaptive phase; no duplicate traversal."
}
audit_local_port_status() {
  # For a local endpoint: exact port and matching IPv4/IPv6/wildcard listener.
  # IPv6 wildcard can be v6-only; the optional HTTP probe is stronger evidence.
  local host="$1" port="$2"
  [ "$TCP_OK" = 1 ] || { echo "UNKNOWN (ss unavailable)"; return; }
  local matches
  matches=$(printf '%s\n' "$TCP_LISTEN" | awk -v h="$host" -v p="$port" '
     {a=$4; if(a ~ (":"p"$")) {sub(":"p"$","",a); if(a==h || a=="*" || a=="0.0.0.0" && h !~ /:/ || a=="[::]") print $0}}')
  if [ -n "$matches" ]; then echo "LISTENER PRESENT: $(printf '%s\n' "$matches" | head -n 1 | cut -c1-300)"
  else echo "NO MATCHING LISTENER (likely 502 if this upstream is used)"; fi
}
audit_upstream() {
  local target="$1" host port path
  target="${target%;}"
  case "$target" in
    unix:*|http://unix:*|https://unix:*)
      path="${target#*unix:}"; path="${path%%:*}"
      if [ "$UNIX_OK" != 1 ]; then echo "$target => UNKNOWN (ss unavailable)"
      elif printf '%s\n' "$UNIX_LISTEN" | awk -v p="$path" '{for(i=1;i<=NF;i++)if($i==p)found=1} END{exit !found}'; then echo "$target => UNIX LISTENER PRESENT"
      elif [ -S "$path" ]; then echo "$target => SOCKET EXISTS BUT NOT LISTENING (possibly stale)"
      elif [ -e "$path" ]; then echo "$target => PATH EXISTS BUT IS NOT A SOCKET"
      else echo "$target => NO UNIX SOCKET/LISTENER"; fi ;;
    *)
      if [[ "$target" =~ ^(https?://)?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|localhost|\[[0-9a-fA-F:]+\]):([0-9]{1,5})(/.*)?$ ]]; then
        host="${BASH_REMATCH[2]}"; port="${BASH_REMATCH[3]}"
        [ "$host" = localhost ] && host=127.0.0.1
        if audit_local_address "$host"; then
          echo "$target => $(audit_local_port_status "$host" "$port")"
        else echo "$target => non-local or unconfirmed address; not assumed broken"; fi
      else echo "$target => dynamic/named/remote upstream; not assumed broken"; fi ;;
  esac
}
audit_http_classify() {
  local code="$1" rc="$2"
  if [ "$rc" != 0 ]; then
    case "$rc" in
      6) echo "DNS FAILURE";; 7) echo "CONNECT FAILURE";;
      28|124|137) echo "TIMEOUT";; 35|51|60) echo "TLS FAILURE";;
      *) echo "TRANSPORT ERROR (curl/timeout exit=$rc)";;
    esac
  else
    case "$code" in
      2??) echo "OK (HTTP response)";;
      3??) echo "REDIRECT (destination not checked)";;
      401|403) echo "ACCESS RESTRICTED";;
      404) echo "NOT FOUND";;
      4??) echo "CLIENT/HTTP ERROR";;
      5??) echo "SERVER ERROR";;
      *) echo "UNKNOWN HTTP STATUS";;
    esac
  fi
}
# Populate the calling function's local args array and url_authority.
# No DNS fallback for local probes: either pin the destination or skip.
audit_curl_pin() {
  local host="$1" original="$2" ip="$3" port="$4"
  if [ "${AUDIT_CURL_MODE:-unavailable}" = connect-to ]; then
    args+=(--connect-to "$host:$original:$ip:$port")
    return 0
  fi
  if [ "$host" = "$ip" ] && [ "$original" = "$port" ] &&
      [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ || "$ip" =~ ^\[[0-9a-fA-F:]+\]$ ]]; then
    return 0
  fi
  # curl 7.29 (CentOS 7) supports IPv4 --resolve but not --connect-to.
  # A non-default backend port requires an explicit URL port and original Host.
  # Keep the hostname in the URL for TLS SNI; never replace it with an IP.
  if [ "${AUDIT_CURL_MODE:-unavailable}" = resolve ] &&
      audit_domain_ok "$host" && [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
    args+=(--resolve "$host:$port:$ip")
    if [ "$original" != "$port" ]; then
      url_authority="$host:$port"
      args+=(-H "Host: $host")
    fi
    return 0
  fi
  return 1
}
audit_http() {
  local label="$1" scheme="$2" domain="$3" ip="$4" port="$5"
  local original=80 result rc code url_authority="$domain"
  # Let the requested curl deadline finish even if the generic command budget is shorter.
  local AUDIT_TIMEOUT=$((AUDIT_HTTP_TIMEOUT+2))
  local args=(curl -q --noproxy '*' -sS --connect-timeout 3 --max-time "$AUDIT_HTTP_TIMEOUT")
  [ "$scheme" = https ] && original=443
  if [ "$label" = PUBLIC ]; then
    # Real DNS/CDN path; verification remains enabled.
    printf '%s %s://%s/ => ' "$label" "$scheme" "$domain"
  else
    # Preserve Host and TLS SNI while testing the local origin.
    printf '%s %s://%s/ via %s:%s => ' "$label" "$scheme" "$domain" "$ip" "$port"
    args+=(-k)
    if ! audit_curl_pin "$domain" "$original" "$ip" "$port"; then echo "NOT CHECKED (curl cannot safely pin local endpoint)"; return 0; fi
  fi
  result=$(audit_cmd "${args[@]}" -o /dev/null -w 'HTTP %{http_code} remote=%{remote_ip} connect=%{time_connect}s total=%{time_total}s\n' "$scheme://$url_authority/" 2>&1); rc=$?
  code=$(printf '%s\n' "$result" | sed -nE 's/^HTTP ([0-9]{3}).*/\1/p' | tail -n1)
  printf '%s [%s]\n' "$(printf '%s' "$result" | tr '\r\n' ' ' | cut -c1-350)" "$(audit_http_classify "${code:-000}" "$rc")"
}
audit_http_status_token() {
  local line="$1" code=UNKNOWN
  if [[ "$line" =~ HTTP[[:space:]]([0-9]{3}) ]]; then code=${BASH_REMATCH[1]}; fi
  case "$line" in
    *'NO LOCAL LISTENER'*|*'NO MATCHING LISTENER'*) echo NO_LISTENER;;
    *'ORIGIN BINDING UNKNOWN OR UNAVAILABLE'*) echo ORIGIN_UNKNOWN;;
    *'NOT CHECKED'*|*'CHECK UNAVAILABLE'*) echo NOT_CHECKED;;
    *'[TIMEOUT]'*) echo "$code/TIMEOUT";;
    *'[CONNECT FAILURE]'*) echo "$code/CONNECT_FAILURE";;
    *'[TLS FAILURE]'*) echo "$code/TLS_FAILURE";;
    *'[DNS FAILURE]'*) echo "$code/DNS_FAILURE";;
    *'[TRANSPORT ERROR'*) echo "$code/TRANSPORT_ERROR";;
    *) echo "$code";;
  esac
}
audit_front_address() {
  local port="$1" address
  local -a concrete=()
  mapfile -t concrete < <(printf '%s\n' "$TCP_LISTEN" | awk -v p="$port" '$4~(":"p"$"){a=$4;sub(":"p"$","",a);if(a!="*"&&a!="0.0.0.0"&&a!="[::]")print a}' | sort -u)
  if ((${#concrete[@]}>1)); then return 1; fi
  if [[ "$(audit_local_port_status 127.0.0.1 "$port")" == LISTENER* ]]; then
    echo 127.0.0.1; return 0
  fi
  address=${concrete[0]:-}
  if [[ "$address" =~ ^[0-9]+(\.[0-9]+){3}$ || "$address" =~ ^\[[0-9a-fA-F:]+\]$ ]]; then
    printf '%s\n' "$address"
  else return 1; fi
}

audit_config_lines() {
  # Do not dump whole configs (they can hold secrets). Source markers from
  # nginx -T associate directives with real included files.
  awk '
    /^# configuration file .*:$/ { src=$0; sub(/^# configuration file /,"",src); sub(/:$/,"",src); pending=""; next }
    { line=$0; sub(/^[[:space:]]*/,"",line); if(line ~ /^#/)next
      sub(/[[:space:]]+#.*/,"",line)
      if(pending!=""){ pending=pending " " line; if(pending !~ /;/)next; line=pending; pending="" }
      else if(line ~ /^server_name[[:space:]]/ && line !~ /;/){pending=line;next}
      if(line ~ /^(server_name|listen|proxy_pass|fastcgi_pass|uwsgi_pass|scgi_pass|grpc_pass|upstream|server|error_log|access_log|include|limit_req|limit_req_zone|limit_conn|limit_conn_zone|root|try_files)[[:space:]]/ || line ~ /^set[[:space:]]+\$root_path[[:space:]]/){
        # Strip URL userinfo/query strings; never expose request headers.
        sub(/[[:space:]]+#.*/,"",line); gsub(/\?[^;[:space:]]+/,"?[REDACTED]",line)
        print (src?src:"config") ":" NR " " line
      }
    }'
}
# Only static metadata: never source configs, execute PHP, or read wp-config.php.
# A per-file nginx association is used only when every server_name in that file
# includes the hostname (shared/multi-site files are deliberately ambiguous).
audit_nginx_domain_directives() {
  local domain="$1"
  awk -v d="$domain" '
    {src=$1; sub(/:[0-9]+$/,"",src)}
    $2=="server_name" {
      matched=0
      for(i=3;i<=NF;i++){v=tolower($i);end=(v~/;/);sub(/;.*/,"",v);gsub(/"/,"",v);sub(/\.$/,"",v);if(v==d)matched=1;if(end)break}
      if(matched)good[src]=1;else bad[src]=1
    }
    $2 ~ /^(listen|root|set|proxy_pass|try_files)$/ {s[++n]=src;line[n]=$0}
    END{for(i=1;i<=n;i++)if(good[s[i]]&&!bad[s[i]])print line[i]}'
}
audit_apache_domain_locations() {
  # apachectl -S supplies file:line and aliases; handle single as well as
  # multiple name-based vhosts. Do not guess a root from the default vhost.
  local domain="$1"
  awk -v d="$domain" '
    function emit(loc){if(loc ~ /^\(\/.*:[0-9]+\)$/){sub(/^\(/,"",loc);sub(/\)$/,"",loc);print loc}}
    {
      if($1=="alias"){if(tolower($2)==d)emit(last);next}
      if($1=="wild")next
      if($NF ~ /^\(\/.*:[0-9]+\)$/){
        last=$NF
        if(tolower($(NF-1))==d)emit(last)
      }
    }' | sort -u
}
audit_apache_domain_bindings() {
  # apachectl -S reports address:port headers followed by namevhosts.
  # Use only static IP/wildcard addresses when Apache is the frontend.
  local domain="$1"
  awk -v d="$domain" '
    function output(a){if(a~/^(\*|[0-9.]+|\[[0-9a-fA-F:]+\]):[0-9]+$/)print "apache-vhost:0 listen " a}
    {
      if($1=="alias"){if(tolower($2)==d)output(last);next}
      if($1=="wild")next
      if($1~/^(\*|[0-9.]+|\[[0-9a-fA-F:]+\]):[0-9]+$/){addr=$1}
      if(NF>=3 && $NF~/^\(\/.*:[0-9]+\)$/){
        last=addr
        if(tolower($(NF-1))==d)output(last)
      }
    }' | sort -u
}
audit_apache_docroot() {
  local loc="$1" file="${1%:*}" line="${1##*:}"
  [[ "$file" = /* && "$line" =~ ^[0-9]{1,8}$ && -f "$file" && -r "$file" ]] || return 0
  # Limit to the mapped VirtualHost block. Global root and includes may
  # apply; unresolved/variable paths must be reported as unknown.
  awk -v start="$line" 'NR<start{next} NR>start+500{exit}
    {v=tolower($0);if(v ~ /^[[:space:]]*<virtualhost[[:space:]]/){if(inblock)exit;inblock=1}
     if(inblock && v ~ /^[[:space:]]*documentroot[[:space:]]/){
       r=$0;sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/,"",r);sub(/[[:space:]]+#.*/,"",r);sub(/[[:space:]]+$/,"",r);gsub(/^"|"$/,"",r);print r
     }
     if(inblock && v ~ /^[[:space:]]*<\/virtualhost>/)exit
    }' "$file" 2>/dev/null
}
audit_site_root() {
  local d="$1" directives="$2" apache_sites="$3" loc root
  local -a roots=() candidates=()
  while IFS= read -r loc; do
    [ -n "$loc" ] || continue
    while IFS= read -r root; do
      [[ "$root" = /* && "$root" != *'$'* ]] && roots+=("$root")
    done < <(audit_apache_docroot "$loc")
  done < <(printf '%s\n' "$apache_sites" | audit_apache_domain_locations "$d")
  while IFS= read -r root; do
    [[ "$root" = /* && "$root" != *'$'* ]] && roots+=("$root")
  done < <(printf '%s\n' "$directives" | awk '$2=="root"{v=$3;sub(/;$/,"",v);gsub(/^"|"$/,"",v);if(v~/^\//)print v} $2=="set"&&$3=="$root_path"{v=$4;sub(/;$/,"",v);gsub(/^"|"$/,"",v);print v}')
  # Deduplicate (HTTP + HTTPS, nginx + Apache); multiple distinct configured
  # roots are ambiguous, even if only one currently exists.
  if ((${#roots[@]})); then
    mapfile -t roots < <(printf '%s\n' "${roots[@]}" | sort -u)
    if ((${#roots[@]}==1)); then printf 'configured\t%s\n' "${roots[0]}"; else printf 'ambiguous\t-\n'; fi
    return
  fi
  # Fallback for panels whose vhost dump is unavailable or uses variables.
  # A layout match is a candidate, not proof of the active document root.
  for root in /var/www/*/data/www/"$d" /home/*/web/"$d"/public_html /home/*/domains/"$d"/public_html /var/www/vhosts/"$d"/httpdocs /www/wwwroot/"$d" /home/*/htdocs/"$d" /var/www/"$d"/public_html /var/www/"$d" /home/"$d"/public_html; do
    [ -d "$root" ] && candidates+=("$root")
  done
  if ((${#candidates[@]}==1)); then printf 'layout-candidate\t%s\n' "${candidates[0]}"
  elif ((${#candidates[@]}>1)); then printf 'ambiguous\t-\n'; else printf 'unknown\t-\n'; fi
}
audit_apache_override_candidates() {
  local domain="$1" root="$2" apache_sites="$3" loc file
  local -a files=()
  while IFS= read -r loc; do [ -n "$loc" ] && files+=("${loc%:*}"); done < <(printf '%s\n' "$apache_sites" | audit_apache_domain_locations "$domain")
  ((${#files[@]})) || return 0
  files+=(/etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /www/server/apache/conf/httpd.conf /usr/local/apache/conf/httpd.conf /etc/apache2/conf/httpd.conf)
  declare -A seen=()
  for file in "${files[@]}"; do
    [ -f "$file" ] && [ -r "$file" ] || continue
    [ -z "${seen[$file]+x}" ] || continue; seen["$file"]=1
    awk -v d="$domain" -v r="$root" '
      {v=tolower($0);if(v~/^[[:space:]]*<directory[[:space:]]/){
        scope=$0;sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/,"",scope);sub(/>[[:space:]]*$/,"",scope);gsub(/^"|"$/,"",scope);sub(/\/$/,"",scope);if(scope=="")scope="/"
        applicable=(scope=="/"||r==scope||index(r,scope "/")==1)
      }else if(v~/^[[:space:]]*<\/directory>/){applicable=0}
      else if(applicable && v~/^[[:space:]]*(allowoverride(list)?|options)[[:space:]]/){
        text=$0;sub(/^[[:space:]]*/,"",text);sub(/[[:space:]]+#.*/,"",text)
        printf "APP_OVERRIDE %s %s:%d scope=%s %s (candidate; includes/merging not evaluated)\n",d,FILENAME,NR,scope,text
      }}' "$file" | head -n 12
  done
  return 0
}
# Static inventory only; never run application PHP/CLI or read credentials.
audit_wp_header_version() {
  local kind="$1" file="$2"
  [ -f "$file" ] && [ -r "$file" ] && [ ! -L "$file" ] || return 0
  head -c 8192 -- "$file" | awk -v k="$kind" '
    {l=$0;sub(/^[[:space:]\/\*#]+/,"",l);sub(/[[:space:]]*\*\/[[:space:]]*$/,"",l)
     if(tolower(l)~("^" k " name[[:space:]]*:"))name=1
     if(tolower(l)~/^version[[:space:]]*:/){sub(/^[^:]+:[[:space:]]*/,"",l);sub(/[[:space:]]+$/,"",l);if(l~/^[a-zA-Z0-9._+-]+$/&&length(l)<=40)version=l}}
    END{if(name)print (version?version:"unknown")}'
}
audit_wp_inventory() {
  local d="$1" root="$2" kind dir item slug version f count total
  local -a names=()
  for kind in plugins mu-plugins themes; do
    dir="$root/wp-content/$kind"
    [ -d "$dir" ] || continue
    names=(); total=0
    for item in "$dir"/*; do
      [ -e "$item" ] || continue
      slug=${item##*/}
      [[ "$slug" =~ ^[a-zA-Z0-9._-]{1,80}$ ]] || continue
      [ -d "$item" ] || { [ -f "$item" ] && [[ "$slug" = *.php ]] && [ "$slug" != index.php ]; } || continue
      ((total+=1)); (("${#names[@]}"<30)) || continue
      names+=("$slug")
      # Detailed installed version only for explicit target, bounded by 30
      # entries and 8 candidate header files per component.
      if [ "$d" = "$AUDIT_DOMAIN" ] && [ ! -L "$item" ]; then
        version=unknown; count=0
        if [ "$kind" = themes ] && [ -d "$item" ]; then
          version=$(audit_wp_header_version theme "$item/style.css"); version=${version:-unknown}
        elif [ -f "$item" ]; then
          version=$(audit_wp_header_version plugin "$item"); version=${version:-unknown}
        elif [ -d "$item" ]; then
          for f in "$item/$slug.php" "$item"/*.php; do
            [ -f "$f" ] || continue
            ((count+=1)); ((count<=8)) || break
            version=$(audit_wp_header_version plugin "$f")
            [ -z "$version" ] || break
          done
          version=${version:-unknown}
        fi
        printf 'APP_COMPONENT %s kind=%s slug=%s installed_version=%s active=unknown (static header)\n' "$d" "$kind" "$slug" "$version"
      fi
    done
    printf 'APP_COMPONENTS %s kind=%s installed_entries=%s listed=%s active=unknown (filesystem inventory)\n' "$d" "$kind" "$total" "$(IFS=,; echo "${names[*]}")"
  done
  return 0
}
audit_register_app_logs() {
  local d="$1" root="$2" f dir i
  local -a dated=() extra=()
  for dir in "$root/storage/logs" "$root/../storage/logs"; do
    dated=("$dir"/laravel-*.log)
    for ((i=${#dated[@]}-1;i>=0 && i>=${#dated[@]}-2;i--)); do extra+=("${dated[i]}"); done
  done
  # Application-specific debug logs can contain credentials/request bodies.
  # Only category/attribution summaries are emitted; symlinks are skipped.
  for f in "$root/wp-content/debug.log" "$root/error_log" "$root/php_error.log" "$root/storage/logs/laravel.log" "$root/../storage/logs/laravel.log" "$root/administrator/logs/error.php" "$root/var/log/prod.log" "$root/../var/log/prod.log" "$root/logs/error.log" "$root/stderr.log" "$root/logs/stderr.log" "${extra[@]}"; do
    [ -f "$f" ] && [ -r "$f" ] && [ ! -L "$f" ] || continue
    [ -z "${AUDIT_APP_LOG_DOMAIN[$f]+x}" ] || continue
    if (("${#AUDIT_APP_LOG_PATHS[@]}">=AUDIT_MAX_FILES)); then
      echo "APP_NOTE $d application-log file cap reached ($AUDIT_MAX_FILES)"
      break
    fi
    AUDIT_APP_LOG_PATHS+=("$f")
    AUDIT_APP_LOG_DOMAIN["$f"]="$d"
  done
  return 0
}
audit_site_files() {
  local d="$1" root="$2" source="$3" apache_bound="${4:-0}" wp=0 file="$2/.htaccess" mode size state
  printf 'APP_ROOT %s source=%s path=%s\n' "$d" "$source" "$root"
  [ "$root" != - ] || return 0
  if [ ! -d "$root" ]; then
    printf 'APP_FINDING %s document root missing or inaccessible (source=%s)\n' "$d" "$source"; return 0
  fi
  if [ -f "$root/wp-includes/version.php" ] && [ -f "$root/wp-load.php" ]; then
    wp=1; printf 'APP_CMS %s WordPress (file markers; no PHP executed)\n' "$d"
  elif [ -f "$root/artisan" ] || [ -f "$root/../artisan" ]; then
    printf 'APP_CMS %s Laravel-like layout (file markers)\n' "$d"
  elif [ -f "$root/configuration.php" ] && [ -d "$root/administrator" ]; then
    printf 'APP_CMS %s Joomla-like layout (file markers)\n' "$d"
  elif [ -f "$root/core/lib/Drupal.php" ]; then
    printf 'APP_CMS %s Drupal-like layout (file markers)\n' "$d"
  fi
  [ ! -f "$root/package.json" ] || printf 'APP_RUNTIME %s Node.js-like layout (package.json exists; runtime not verified)\n' "$d"
  if [ -f "$root/manage.py" ] || [ -f "$root/pyproject.toml" ] || [ -f "$root/requirements.txt" ]; then
    printf 'APP_RUNTIME %s Python-like layout (file markers; runtime not verified)\n' "$d"
  fi
  if [ -L "$file" ]; then
    state=symlink
  elif [ ! -e "$file" ]; then
    state=missing
  elif [ ! -f "$file" ] || [ ! -r "$file" ]; then
    state=unreadable
  else
    size=$(stat -c %s -- "$file" 2>/dev/null || echo unknown)
    mode=$(stat -c %a -- "$file" 2>/dev/null || echo unknown)
    if [ "$size" = 0 ]; then state=empty
    elif head -c 65536 -- "$file" | grep -iE '^[[:space:]]*RewriteRule[[:space:]]' >/dev/null; then state=rewrite-present
    else state=no-rewrite-seen; fi
    printf 'APP_HTACCESS %s state=%s bytes=%s mode=%s (first 64KiB; no content printed)\n' "$d" "$state" "$size" "$mode"
    if [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( 8#$mode & 2 )); then
      printf 'APP_FINDING %s .htaccess is world-writable\n' "$d"
    fi
  fi
  case "$state" in missing|symlink|unreadable) printf 'APP_HTACCESS %s state=%s\n' "$d" "$state";; esac
  if [ "$wp" = 1 ] && [[ "$state" = empty || "$state" = missing || "$state" = no-rewrite-seen ]]; then
    if [ "$apache_bound" = 1 ]; then
      printf 'APP_FINDING %s WordPress .htaccess %s with Apache vhost; pretty URLs may fail if routing is not configured elsewhere\n' "$d" "$state"
    else
      printf 'APP_NOTE %s WordPress .htaccess %s; not an error by itself (nginx-only or external rewrite configuration possible)\n' "$d" "$state"
    fi
  fi
  [ -f "$root/index.php" ] || [ -f "$root/index.html" ] || printf 'APP_FINDING %s index.php/index.html absent (may be intentional)\n' "$d"
}
audit_local_address() {
  local host="$1" bare="$1"
  [[ "$host" = 127.* || "$host" = '[::1]' ]] && return 0
  bare=${bare#\[}; bare=${bare%\]}
  grep -Fxq -- "$bare" <<< "${AUDIT_LOCAL_IPS:-}" && return 0
  # Exact bound listener is also evidence; a wildcard listener alone is not.
  printf '%s\n' "$TCP_LISTEN" | awk -v h="$host" '{a=$4;sub(/:[0-9]+$/,"",a);if(a==h)found=1} END{exit !found}'
}
audit_domain_front() {
  local port="$1" directives="$2" entry host specific=0
  local -a addresses=() wild=()
  # Explicit per-domain binding takes precedence over a global wildcard.
  while IFS= read -r entry; do
    entry=${entry%;}
    if [[ "$entry" = "$port" || "$entry" = "*:$port" || "$entry" = "0.0.0.0:$port" ]]; then
      [[ "$(audit_local_port_status 127.0.0.1 "$port")" == LISTENER* ]] && wild+=(127.0.0.1)
    elif [ "$entry" = "[::]:$port" ]; then
      [[ "$(audit_local_port_status '[::1]' "$port")" == LISTENER* ]] && wild+=('[::1]')
    elif [[ "$entry" =~ ^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|\[[0-9a-fA-F:]+\]):$port$ ]]; then
      host=${BASH_REMATCH[1]}; specific=1
      if audit_local_address "$host" && [[ "$(audit_local_port_status "$host" "$port")" == LISTENER* ]]; then addresses+=("$host"); fi
    fi
  done < <(printf '%s\n' "$directives" | awk '$2=="listen"{print $3}')
  if ((specific)); then
    if ((${#addresses[@]})); then
      mapfile -t addresses < <(printf '%s\n' "${addresses[@]}" | sort -u)
      printf '%s\n' "${addresses[0]}"; return 0
    fi
    return 1 # configured address is not locally confirmed; never dial a remote IP
  fi
  if ((${#wild[@]})); then printf '%s\n' "${wild[0]}"; return 0; fi
  audit_front_address "$port"
}
audit_path_ok() {
  # Explicit, simple paths only: no userinfo, query strings, fragments,
  # control chars, percent-encoding, traversal, or credentials.
  [[ "$1" =~ ^/[A-Za-z0-9._~/-]*$ && "$1" != //* && "$1" != *..* && ${#1} -le 200 ]]
}
audit_route_http() {
  local label="$1" scheme="$2" d="$3" ip="$4" port="$5" path="$6" original=80 result rc code type
  local url_authority="$d"
  # Let the requested curl deadline finish even if the generic command budget is shorter.
  local AUDIT_TIMEOUT=$((AUDIT_HTTP_TIMEOUT+2))
  local args=(curl -q --noproxy '*' -sS --connect-timeout 3 --max-time "$AUDIT_HTTP_TIMEOUT")
  [ "$scheme" = https ] && original=443
  if [ "$label" != PUBLIC ]; then
    args+=(-k)
    if ! audit_curl_pin "$d" "$original" "$ip" "$port"; then
      printf 'APP_ROUTE %s %s %s %s => NOT CHECKED (curl cannot safely pin local endpoint)\n' "$d" "$label" "$scheme" "$path"
      return 0
    fi
    [ "$label" = BACKEND ] && args+=(-H 'X-Forwarded-Proto: https')
  fi
  result=$(audit_cmd "${args[@]}" -o /dev/null -w '%{http_code} %{content_type}' "$scheme://$url_authority$path" 2>/dev/null); rc=$?
  code=${result%% *}; type=${result#* }
  [[ "$code" =~ ^[0-9]{3}$ ]] || code=000
  # Emit only a media type, never arbitrary header values or response bodies.
  type=${type%%;*}; [[ "$type" =~ ^[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+$ ]] || type=unknown
  printf 'APP_ROUTE %s %s %s %s via=%s:%s HTTP %s type=%s [%s]\n' "$d" "$label" "$scheme" "$path" "${ip:-DNS}" "$port" "$code" "$type" "$(audit_http_classify "$code" "$rc")"
}
audit_route_pair() {
  local label="$1" scheme="$2" d="$3" ip="$4" port="$5" wp="$6" start="$7" p out pretty="" query=""
  local -a paths=()
  [ "$wp" = 1 ] && paths+=(/wp-json/ '/index.php?rest_route=/')
  # Login GET only for the explicit target. Never submit credentials or follow redirects.
  [ "$wp" = 1 ] && [ "$d" = "$AUDIT_DOMAIN" ] && paths+=(/wp-login.php)
  [ "$d" = "$AUDIT_DOMAIN" ] && [ -n "$AUDIT_PATH" ] && paths+=("$AUDIT_PATH")
  for p in "${paths[@]}"; do
    if ((SECONDS-start>=AUDIT_HTTP_BUDGET)); then printf 'APP_ROUTE %s %s %s => NOT CHECKED (HTTP time budget)\n' "$d" "$label" "$p"; continue; fi
    out=$(audit_route_http "$label" "$scheme" "$d" "$ip" "$port" "$p")
    printf '%s\n' "$out"
    [ "$p" = /wp-json/ ] && pretty="$out"
    [ "$p" = '/index.php?rest_route=/' ] && query="$out"
  done
  if [[ "$pretty" == *' HTTP 404 '* && "$query" == *' HTTP 200 type=application/json '* ]]; then
    printf 'APP_FINDING %s %s WordPress REST pretty path=404 but query route=200 JSON; likely rewrite/routing or intentional REST restriction; compare .htaccess and vhost rules\n' "$d" "$label"
  elif [[ "$pretty" == *' HTTP 200 type='* && "$pretty" != *' HTTP 200 type=application/json '* && "$query" == *' HTTP 200 type=application/json '* ]]; then
    printf 'APP_FINDING %s %s WordPress REST pretty path=200 non-JSON but query route=200 JSON; inspect routing, redirects, cache or intentional filtering\n' "$d" "$label"
  fi
  return 0
}
audit_dns_status() {
  local records="$1" local_ips="$2" resolved matches=0 total=0
  while IFS= read -r resolved; do
    [[ "$resolved" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    ((total+=1))
    grep -Fxq -- "$resolved" <<< "$local_ips" && ((matches+=1))
  done <<< "$records"
  if ((total==0)); then echo 'A-запись не получена (проверьте DNS/timeout/NXDOMAIN)'
  elif ((matches==total)); then echo 'OK -> все A-записи совпадают с IP сервера'
  elif ((matches>0)); then echo 'Часть A-записей совпадает с IP сервера; проверьте балансировку'
  elif [ -z "$local_ips" ]; then echo 'Неизвестно: IP сервера не определены'
  else echo 'A-записи не совпадают с известными IP сервера (CDN/прокси возможен)'; fi
}
if [ -n "$AUDIT_PATH" ] && { [ -z "$AUDIT_DOMAIN" ] || ! audit_path_ok "$AUDIT_PATH"; }; then
  echo "[!] AUDIT_PATH requires AUDIT_DOMAIN and a simple absolute URL path (no query, fragment, or credentials)." >&2
  exit 2
fi
audit_web() {
  sep "INCIDENT — WEB STACK / VHOST ROUTING / UPSTREAM HEALTH"
  TCP_LISTEN=$(audit_cmd ss -H -lntp 2>&1); TCP_OK=$?
  [ "$TCP_OK" = 0 ] && { TCP_OK=1; printf '%s\n' "$TCP_LISTEN" | head -n 70; } || { TCP_OK=0; printf '%s\n' "$TCP_LISTEN" | head -n 3; }
  UNIX_LISTEN=$(audit_cmd ss -H -lxnp 2>&1); UNIX_OK=$?
  [ "$UNIX_OK" = 0 ] && { UNIX_OK=1; printf '%s\n' "$UNIX_LISTEN" | grep -Ei 'php|nginx|apache|httpd|lsws|mysql|redis' | head -n 50; } || { UNIX_OK=0; echo "Unix listeners unavailable"; }
  AUDIT_LOCAL_IPS=""
  if has ip; then AUDIT_LOCAL_IPS=$(audit_cmd ip -o addr show 2>/dev/null | awk '{for(i=1;i<NF;i++)if($i=="inet"||$i=="inet6"){split($(i+1),a,"/");print a[1]}}' | sort -u); fi
  local ng="" routes="" apache_sites="" records="" f d target s p directives root_info root_source root app_wp app_probe app_count=0 app_skipped=0 app_front="" app_scheme=""
  local targets=()
  if [ -n "$NGINX_BIN" ]; then
    audit_exec "$NGINX_BIN" -v
    audit_exec "$NGINX_BIN" -t
    # Config dump kept in memory only and never printed unfiltered.
    ng=$(audit_cmd "$NGINX_BIN" -T 2>/dev/null); local rc=$?
    if [ "$rc" -ne 0 ]; then echo "[!] nginx -T unavailable (exit=$rc); reading known vhost files instead."; fi
    routes=$(printf '%s\n' "$ng" | audit_config_lines)
    if [ -z "$routes" ] || [ "$rc" -ne 0 ]; then
      routes+=$'\n'
      for f in /www/server/panel/vhost/nginx/*.conf /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf /etc/nginx/vhosts/*/*.conf /etc/nginx/fastpanel2-sites/*/*.conf /home/*/conf/web/*/nginx.conf /home/*/conf/web/*.nginx.conf /home/*/conf/web/*.nginx.ssl.conf /usr/local/directadmin/data/users/*/nginx.conf; do
        [ -f "$f" ] || continue
        routes+=$( { printf '# configuration file %s:\n' "$f"; cat "$f"; } | audit_config_lines)
        routes+=$'\n'
      done
    fi
    echo "--- nginx on-disk configuration (not necessarily loaded by running master) ---"
    echo "--- selected directives (file and dump line) ---"
    printf '%s\n' "$routes" | head -n 180 | cut -c1-1000
    [ -n "$AUDIT_DOMAIN" ] && { echo "--- target domain configuration ---"; printf '%s\n' "$routes" | grep -F "$AUDIT_DOMAIN" | head -n 30 | cut -c1-1000; }
    echo "--- configured upstream endpoints vs actual listeners ---"
    mapfile -t targets < <(printf '%s\n' "$routes" | awk '$2 ~ /^(proxy_pass|fastcgi_pass|uwsgi_pass|scgi_pass|grpc_pass)$/ {print $3} $2=="server" && $3 ~ /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:|localhost:|\[[0-9a-fA-F:]+\]:|unix:)/ {print $3}' | sort -u | head -n 100)
    for target in "${targets[@]}"; do
      local endpoint_status
      endpoint_status=$(audit_upstream "$target")
      printf '%s\n' "$endpoint_status"
      # Show where matching endpoints occur, even if the full dump was capped.
      if [[ "$endpoint_status" == *"NO MATCHING LISTENER"* || "$endpoint_status" == *"NO UNIX SOCKET"* ]]; then
        printf '%s\n' "$routes" | awk -v t="$target" '$3==t {print "  referenced:",$0}' | head -n 4 | cut -c1-400
      fi
    done
    records+=$(printf '%s\n' "$routes" | audit_nginx_site_records)
    records+=$'\n'
  fi
  if [ -n "$APACHE_BIN" ]; then
    echo "--- Apache ($APACHE_BIN) ---"
    audit_exec "$APACHE_BIN" -v
    audit_exec "$APACHE_BIN" -t
    echo "--- Apache routing modules (current on-disk config) ---"
    audit_cmd "$APACHE_BIN" -M 2>/dev/null | grep -E 'rewrite_module|proxy_module|proxy_fcgi_module|fcgid_module|dir_module' | head -n 10 || true
    apache_sites=$(audit_cmd "$APACHE_BIN" -S 2>&1); local apache_rc=$?
    printf '%s\n' "$apache_sites" | head -n 100 | cut -c1-1000
    records+=$(printf '%s\n' "$apache_sites" | audit_apache_site_records)
    records+=$'\n'
    if [ "$apache_rc" -ne 0 ]; then
      echo "[!] Apache -S incomplete; reading known vhost paths (on-disk candidates)."
      records+=$(for f in /www/server/panel/vhost/apache/*.conf /etc/apache2/sites-enabled/* /etc/apache2/vhosts/*/*.conf /etc/httpd/conf.d/*.conf /etc/apache2/fastpanel2-sites/*/*.conf /etc/httpd/fastpanel2-sites/*/*.conf /home/*/conf/web/*/apache2.conf /home/*/conf/web/*.httpd.conf /home/*/conf/web/*.httpd.ssl.conf /usr/local/directadmin/data/users/*/httpd.conf /var/www/vhosts/system/*/conf/httpd.conf /etc/apache2/conf/httpd.conf /usr/local/apache/conf/httpd.conf; do
        [ -f "$f" ] || continue
        awk 'tolower($1)=="servername"{print "primary",$2} tolower($1)=="serveralias"{for(i=2;i<=NF;i++)print "alias",$i}' "$f"
      done)
      records+=$'\n'
    fi
    # Select active config paths only; don't recurse into .bak/original.
    for f in /www/server/apache/conf/httpd.conf /www/server/apache/conf/extra/httpd-mpm.conf /etc/apache2/ports.conf /etc/apache2/mods-enabled/mpm*.conf /etc/httpd/conf/httpd.conf /etc/httpd/conf.modules.d/*mpm*.conf; do
      [ -f "$f" ] || continue
      grep -HiE '^[[:space:]]*(Listen|Include(Optional)?|ErrorLog|MaxRequestWorkers|ServerLimit|ThreadsPerChild|StartServers|MaxConnectionsPerChild)[[:space:]]' "$f" | head -n 30
    done
  fi
  if [ -n "$OLS_BIN" ] || [ -d /usr/local/lsws/conf ]; then
    echo "--- LiteSpeed / OpenLiteSpeed ---"
    [ -n "$OLS_BIN" ] && audit_exec "$OLS_BIN" -v
    for f in /usr/local/lsws/conf/httpd_config.conf /www/server/panel/vhost/openlitespeed/listen/*.conf; do
      [ -f "$f" ] || continue
      grep -HiE '^[[:space:]]*(include|listener|address|secure|map)[[:space:]]' "$f" | head -n 20 | cut -c1-600
    done | head -n 60
    records+=$(for f in /usr/local/lsws/conf/httpd_config.conf /www/server/panel/vhost/openlitespeed/listen/*.conf /www/server/panel/vhost/openlitespeed/detail/*.conf /usr/local/lsws/conf/vhosts/*/vhconf.conf; do
        [ -f "$f" ] && audit_ols_site_records < "$f"
      done)
    records+=$'\n'
    for f in /usr/local/lsws/conf/httpd_config.conf /usr/local/lsws/conf/httpd_config.conf.txt /www/server/panel/vhost/openlitespeed/listen/*.conf; do
      [ -f "$f" ] && stat -c '%y %n' "$f"
    done | head -n 25
  fi
  [ -n "$AUDIT_DOMAIN" ] && records+="target $AUDIT_DOMAIN"$'\n'
  # Retain the same complete inventory for later DNS checks; no second dump.
  mapfile -t AUDIT_DISCOVERED_DOMAINS < <(printf '%s\n' "$records" | audit_site_order)
  echo "--- SITE INVENTORY (configured hostnames, not proof of live DNS) ---"
  printf 'Discovered %s unique hostnames (including explicit target, if set).\n' "${#AUDIT_DISCOVERED_DOMAINS[@]}"
  for d in "${AUDIT_DISCOVERED_DOMAINS[@]}"; do printf 'SITE %s\n' "$d"; done
  # A stable digest of the complete deduplicated set, even if HTTP is capped.
  # Equal digests mean the hostname inventory matches, not that files match.
  if has sha256sum; then
    printf 'SITE INVENTORY SHA256 %s (sorted hostnames only)\n' "$(printf '%s\n' "${AUDIT_DISCOVERED_DOMAINS[@]}" | sed '/^$/d' | LC_ALL=C sort -u | sha256sum | awk '{print $1}')"
  fi
  echo "--- HTTP GET results (local origin; no redirects; local TLS verification disabled) ---"
  local count=0 skipped=0 start_seconds front_ip backend_status backend_ip
  local front_http front_https front_result front_code responding=0 attention=0 incomplete=0
  echo "HTTP limits: names=$AUDIT_MAX_SITES budget=${AUDIT_HTTP_BUDGET}s per_request=${AUDIT_HTTP_TIMEOUT}s (budget checked between sites; bounded requests may finish later)"
  echo "--- Application metadata (read-only; no config secrets, no PHP execution) ---"
  local meta_count=0
  declare -A app_wordpress=() app_inventory_root=()
  declare -ga AUDIT_APP_LOG_PATHS=()
  declare -gA AUDIT_APP_LOG_DOMAIN=()
  for d in "${AUDIT_DISCOVERED_DOMAINS[@]}"; do
    ((meta_count+=1))
    ((meta_count<=AUDIT_MAX_SITES)) || break
    directives=$(printf '%s\n' "$routes" | audit_nginx_domain_directives "$d")
    if [ -z "$NGINX_BIN" ] && [ -n "$APACHE_BIN" ]; then
      directives+=$'\n'$(printf '%s\n' "$apache_sites" | audit_apache_domain_bindings "$d")
    fi
    root_info=$(audit_site_root "$d" "$directives" "$apache_sites")
    IFS=$'\t' read -r root_source root <<< "$root_info"
    local apache_bound=0 apache_locations
    apache_locations=$(printf '%s\n' "$apache_sites" | audit_apache_domain_locations "$d")
    [ -z "$apache_locations" ] || apache_bound=1
    audit_site_files "$d" "$root" "$root_source" "$apache_bound"
    printf '%s\n' "$directives" | awk -v d="$d" '$2=="listen"{print "APP_BINDING " d " " $1 " " $3 " (on-disk candidate)"} $2=="try_files"{printf "APP_ROUTE_CONFIG %s %s",d,$1;for(i=2;i<=NF;i++)printf " %s",$i;print " (on-disk candidate)"}' | sort -u | head -n 12
    if [ "$root" != - ]; then audit_apache_override_candidates "$d" "$root" "$apache_sites"; fi
    if [ "$root" != - ] && [ -d "$root" ]; then
      audit_register_app_logs "$d" "$root"
      if [ -f "$root/wp-includes/version.php" ] && [ -f "$root/wp-load.php" ]; then
        app_wordpress["$d"]=1
        # Shared document roots share static inventory, not HTTP health.
        if [ -n "${app_inventory_root[$root]:-}" ]; then
          printf 'APP_INVENTORY_SHARED %s with=%s (same document-root path; HTTP checks remain independent)\n' "$d" "${app_inventory_root[$root]}"
        else
          app_inventory_root["$root"]="$d"
          audit_wp_inventory "$d" "$root"
        fi
      fi
    fi
  done
  echo "APP_METADATA checked=$((meta_count>AUDIT_MAX_SITES?AUDIT_MAX_SITES:meta_count)) discovered=${#AUDIT_DISCOVERED_DOMAINS[@]} (layout candidates are not active vhost proof)"
  echo "--- HTTP and optional application route probes ---"
  start_seconds=$SECONDS
  for d in "${AUDIT_DISCOVERED_DOMAINS[@]}"; do
    if [ "${SKIP_HTTP:-0}" = 1 ] || ! has curl; then
      echo "SITE $d => NOT CHECKED (SKIP_HTTP=1 or missing curl)"
    elif [ "$TCP_OK" != 1 ] && { [ "${SKIP_NET:-0}" = 1 ] || { [ "$d" != "$AUDIT_DOMAIN" ] && [ "${AUDIT_PUBLIC_HTTP:-0}" != 1 ]; }; }; then
      echo "SITE $d => NOT CHECKED (ss unavailable; public check disabled)"
    elif ((count >= AUDIT_MAX_SITES)); then
      echo "SITE $d => NOT CHECKED (site probe cap $AUDIT_MAX_SITES)"
    elif ((SECONDS - start_seconds >= AUDIT_HTTP_BUDGET)); then
      echo "SITE $d => NOT CHECKED (HTTP time budget ${AUDIT_HTTP_BUDGET}s)"
    else
      ((count+=1))
      front_http=NOT_CHECKED; front_https=NOT_CHECKED
      directives=$(printf '%s\n' "$routes" | audit_nginx_domain_directives "$d")
      if [ -z "$NGINX_BIN" ] && [ -n "$APACHE_BIN" ]; then
        directives+=$'\n'$(printf '%s\n' "$apache_sites" | audit_apache_domain_bindings "$d")
      fi
      app_wp=${app_wordpress[$d]:-0}; app_probe=0; app_front=""; app_scheme=""
      if [ "$d" = "$AUDIT_DOMAIN" ] && { [ "$app_wp" = 1 ] || [ -n "$AUDIT_PATH" ]; }; then
        app_probe=1
      elif [ "$app_wp" = 1 ] && ((app_count<AUDIT_APP_SITES)); then
        app_probe=1; ((app_count+=1))
      elif [ "$app_wp" = 1 ]; then ((app_skipped+=1)); fi
      if [ "$TCP_OK" != 1 ]; then
        echo "SITE $d => LOCAL CHECK UNAVAILABLE (ss unavailable)"
      else
        for s in http https; do
          p=80; [ "$s" = https ] && p=443
          if front_ip=$(audit_domain_front "$p" "$directives"); then
            if ! printf '%s\n' "$directives" | awk -v p="$p" '$2=="listen"{v=$3;sub(/;$/,"",v);if(v==p||v~(":"p"$"))found=1}END{exit !found}'; then
              echo "APP_NOTE $d $s frontend IP $front_ip is a listener fallback; exact vhost binding not resolved"
            fi
            front_result=$(audit_http FRONT "$s" "$d" "$front_ip" "$p")
            printf '%s\n' "$front_result"
            front_code=$(audit_http_status_token "$front_result")
            app_front="$front_ip"; app_scheme="$s"
          else
            if printf '%s\n' "$TCP_LISTEN" | awk -v p="$p" '$4~(":"p"$"){found=1}END{exit !found}'; then
              echo "FRONT $s://$d/ => ORIGIN BINDING UNKNOWN OR UNAVAILABLE on port $p (not guessed)"
              front_code=ORIGIN_UNKNOWN
            else echo "FRONT $s://$d/ => NO LOCAL LISTENER on port $p"; front_code=NO_LISTENER; fi
          fi
          if [ "$s" = http ]; then front_http=$front_code; else front_https=$front_code; fi
        done
        while IFS= read -r target; do
          if [[ "$target" =~ ^(https?)://([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|localhost|\[[0-9a-fA-F:]+\]):([0-9]{1,5})(/)?\;?$ ]]; then
            s="${BASH_REMATCH[1]}"; backend_ip="${BASH_REMATCH[2]}"; p="${BASH_REMATCH[3]}"
            [ "$backend_ip" = localhost ] && backend_ip=127.0.0.1
            if ! audit_local_address "$backend_ip"; then continue; fi
            backend_status=$(audit_local_port_status "$backend_ip" "$p")
            if [[ "$backend_status" == LISTENER* ]]; then
              audit_http BACKEND "$s" "$d" "$backend_ip" "$p"
              [ "$app_probe" = 1 ] && [ "$d" = "$AUDIT_DOMAIN" ] && audit_route_pair BACKEND "$s" "$d" "$backend_ip" "$p" "$app_wp" "$start_seconds"
            else echo "BACKEND $s://$d/ via $backend_ip:$p => $backend_status"; fi
          fi
        done < <(printf '%s\n' "$directives" | awk '$2=="proxy_pass"{print $3}' | sort -u | head -n 4)
        if [ "$app_probe" = 1 ] && [ -n "$app_front" ]; then
          p=80; [ "$app_scheme" = https ] && p=443
          audit_route_pair FRONT "$app_scheme" "$d" "$app_front" "$p" "$app_wp" "$start_seconds"
        fi
      fi
      if [ "${SKIP_NET:-0}" != 1 ] && { [ "$d" = "$AUDIT_DOMAIN" ] || [ "${AUDIT_PUBLIC_HTTP:-0}" = 1 ]; }; then
        audit_http PUBLIC https "$d" "" 443
        if [ "$app_probe" = 1 ] && [ "$d" = "$AUDIT_DOMAIN" ]; then
          audit_route_pair PUBLIC https "$d" "" 443 "$app_wp" "$start_seconds"
        fi
      fi
      if [[ "$front_http" =~ ^[23][0-9]{2}$ && "$front_https" =~ ^[23][0-9]{2}$ ]]; then
        ((responding+=1))
      elif [ "$front_http" = NOT_CHECKED ] || [ "$front_https" = NOT_CHECKED ]; then
        ((incomplete+=1))
      else ((attention+=1)); fi
      printf 'SITE RESULT %s http=%s https=%s\n' "$d" "$front_http" "$front_https"
      continue
    fi
    ((skipped+=1)); ((incomplete+=1))
    printf 'SITE RESULT %s http=NOT_CHECKED https=NOT_CHECKED\n' "$d"
  done
  echo "SITE HEALTH: both_HTTP_2xx_or_3xx=$responding attention=$attention incomplete=$incomplete (local root responses; redirects and apps not fully verified)"
  echo "APP_SUMMARY automatic WordPress route probes=$app_count skipped by app-site cap=$app_skipped; explicit target prioritized; no login POSTs"
  echo "SITE SUMMARY: discovered=${#AUDIT_DISCOVERED_DOMAINS[@]} selected=$count skipped=$skipped (HTTP results are point-in-time, not full application health)."
  ((skipped==0)) || echo "[!] Raise AUDIT_MAX_SITES/AUDIT_HTTP_BUDGET or set AUDIT_DOMAIN to prioritize specific names."
  echo "403/redirect/HTTP 200 alone is not proof of backend health; compare routing, logs and application response."

}
audit_app_log_signals() {
  local file="$1" domain="${2:-unknown}"
  awk -v f="$file" -v domain="$domain" '
    function category(x) {
      if(x~/allowed memory size.*exhausted|out of memory|memory exhausted/)return "memory_exhausted"
      if(x~/no space left on device|disk quota exceeded|database or disk is full/)return "storage_full"
      if(x~/table.*(doesn.t exist|not exist|unknown table)|no such table/)return "database_missing_table"
      if(x~/table.*(crash|corrupt)|database.*corrupt/)return "database_corruption"
      if(x~/error establishing a database connection|sqlstate\[hy000\].*connection|mysql.*(connection refused|server has gone away)|database.*(connection refused|unable to connect)|too many connections/)return "database_connection"
      if(x~/access denied for user|sqlstate\[28000\]|authentication failed.*database/)return "database_auth"
      if(x~/access denied|insufficient privilege|permission denied/ && x~/max_allowed_packet/ && x~/set[[:space:]]+(@@)?global/)return "database_global_packet_denied"
      if(x~/access denied|insufficient privilege|permission denied/ && x~/(privilege|set[[:space:]]+(@@)?global)/ && x~/(database error|sqlstate|for query|mysql|mariadb|privilege)/)return "database_privilege"
      if(x~/wordpress database error|sqlstate\[|database query error/)return "database_query"
      if(x~/call to undefined (function|method)|class .* not found|interface .* not found|trait .* not found|cannot redeclare|failed opening required|require.*failed to open stream|cannot load.*extension|unable to load dynamic library|cannot find module|module_not_found|modulenotfounderror|no module named|importerror/)return "dependency_or_compatibility"
      if(x~/php parse error|syntax error|syntaxerror|unexpected token/)return "syntax_error"
      if(x~/typeerror|argumentcounter|argument.*must be of type|unsupported operand types/)return "type_error"
      if(x~/captcha|recaptcha|turnstile/)return "captcha"
      if(x~/rewrite.*(error|denied|loop|limit)|redirect.*(loop|limit)|htaccess.*(invalid|denied|not allowed)/)return "routing"
      if(x~/primary script unknown|no input file specified|script not found|unable to open primary script|no such file or directory|file not found/)return "missing_file"
      if(x~/permission denied|client denied by server configuration|operation not permitted/)return "permission"
      if(x~/maximum execution time.*exceeded|connection timed out|upstream timed out|read data timeout|curl error 28|gateway timeout/)return "timeout"
      if(x~/ssl certificate problem|certificate verify failed|ssl handshake|tls handshake/)return "tls"
      if(x~/connection refused|could not resolve host|network is unreachable|curl error [67]:/)return "network"
      if(x~/php fatal error|uncaught (error|exception)|fatal error|critical error|segmentation fault|referenceerror|attributeerror|keyerror|runtimeerror|traceback \(most recent call last\)/)return "fatal_or_exception"
      if(x~/php deprecated|deprecation warning|deprecated:/)return "deprecated"
      if(x~/php warning|warning:|undefined array key|undefined property/)return "runtime_warning"
      if(x~/php notice|notice: undefined/)return "runtime_notice"
      if(x~/\.(error|critical|alert|emergency):|exception:|exception occurred|application error/)return "application_exception"
      return ""
    }
    function severity(x,c) {
      if(x~/fatal error|uncaught|parse error|critical|emergency/||c=="memory_exhausted"||c=="syntax_error"||c=="storage_full")return "fatal"
      if(c~/^(database_|dependency_|type_error|permission|missing_file|routing|timeout|tls|network|fatal_or_exception|application_exception)/)return "error"
      if(c=="runtime_notice"||c=="deprecated")return "notice"
      return "warning"
    }
    function component(x, m,a) {
      if(x~/wpvivid_restore|wp_ajax_wpvivid_do_restore/)return "wordpress-plugins/wpvivid-backuprestore"
      if(match(x,/wp-content\/(plugins|mu-plugins|themes)\/[a-z0-9_.-]+/)){
        m=substr(x,RSTART,RLENGTH);split(m,a,"/");return "wordpress-" a[2] "/" a[3]}
      if(match(x,/vendor\/[a-z0-9_.-]+\/[a-z0-9_.-]+/))return "composer-" substr(x,RSTART,RLENGTH)
      if(match(x,/node_modules\/(@[a-z0-9_.-]+\/)?[a-z0-9_.-]+/))return "node-" substr(x,RSTART,RLENGTH)
      if(match(x,/site-packages\/[a-z0-9_.-]+/))return "python-" substr(x,RSTART,RLENGTH)
      if(match(x,/modules\/(contrib|custom)\/[a-z0-9_.-]+/))return "drupal-" substr(x,RSTART,RLENGTH)
      if(match(x,/components\/com_[a-z0-9_.-]+/))return "joomla-" substr(x,RSTART,RLENGTH)
      if(match(x,/plugins\/[a-z0-9_.-]+\/[a-z0-9_.-]+/))return "plugin-path/" substr(x,RSTART,RLENGTH)
      return ""
    }
    function sev_rank(s){return s=="fatal"?4:s=="error"?3:s=="warning"?2:1}
    {x=tolower($0);c=category(x);comp=component(x)
      if(x~/captcha|recaptcha|turnstile/){
        captcha++
        if(match(x,/wp-content\/plugins\/[a-z0-9_-]+/)){p=substr(x,RSTART,RLENGTH);sub(/^.*\//,"",p);plugins[p]=1}
      }
      if(c=="routing")routing++
      if(c=="database_global_packet_denied"){
        if(match(x,/max_allowed_packet[[:space:]]*=[[:space:]]*[0-9]+/)){
          p=substr(x,RSTART,RLENGTH);sub(/^.*=[[:space:]]*/,"",p)
          if(length(p)<=10&&p+0>0&&p+0<=1073741824&&p+0>packet_max)packet_max=p+0
        }
      }
      if(c=="database_missing_table")db++
      if(c=="missing_file")script++
      if(c=="permission")permission++
      if(c!=""){
        sev=severity(x,c);key=sev SUBSEP c;categories[key]++
        if(comp!=""){
          key=comp SUBSEP sev SUBSEP c;hits[key]++
        }
      }else if(comp!="" && x~/^[[:space:]]*#[0-9]+[[:space:]]/){stack[comp]++}
    }
    END{
      if(captcha){p="";for(k in plugins)p=p (p?",":"") k;printf "APP_LOG %s captcha_signals=%d plugins=%s (sampled; authentication failure cause unknown)\n",f,captcha,(p?p:"unknown")}
      if(routing||db||script||permission)printf "APP_LOG %s routing_signals=%d missing_table_signals=%d missing_script_signals=%d permission_signals=%d (sampled; may be intentional requests)\n",f,routing,db,script,permission
      if(packet_max>0)printf "APP_DB_PACKET domain=%s requested_max_bytes=%.0f (sampled denied SET GLOBAL; not proof of required setting)\n",domain,packet_max
      # Rank fatal/error categories ahead of noisy notices. Fixed output cap;
      # report counts only, never bodies, query values, credentials or traces.
      for(i=1;i<=8;i++){
        best="";score=-1
        for(k in categories){split(k,a,SUBSEP);rank=sev_rank(a[1])*100000+categories[k];if(rank>score||(rank==score&&k<best)){score=rank;best=k}}
        if(best=="")break
        split(best,a,SUBSEP)
        printf "APP_ERROR source=%s domain=%s severity=%s category=%s count=%d (sampled)\n",f,domain,a[1],a[2],categories[best]
        delete categories[best]
      }
      for(i=1;i<=10;i++){
        best="";score=-1
        for(k in hits){split(k,a,SUBSEP);rank=sev_rank(a[2])*100000+hits[k];if(rank>score||(rank==score&&k<best)){score=rank;best=k}}
        if(best=="")break
        split(best,a,SUBSEP)
        printf "APP_COMPONENT_ERROR source=%s domain=%s component=%s severity=%s category=%s count=%d (log path or signature association; not proven root cause)\n",f,domain,a[1],a[2],a[3],hits[best]
        delete hits[best]
      }
      for(k in stack){if(++seen_stack>3)break;printf "APP_STACK_MENTION source=%s domain=%s component=%s count=%d (stack frame only; not culprit proof)\n",f,domain,k,stack[k]}
    }'
}
audit_log_domain() {
  local file="$1" d base="${1##*/}"
  for d in "${AUDIT_DISCOVERED_DOMAINS[@]}"; do
    if [[ "$base" = "$d.error.log" || "$base" = "$d-error_log" || "$base" = "$d.error_log" || "$file" = *"/$d/"* ]]; then
      printf '%s\n' "$d"; return 0
    fi
  done
  echo unknown
}
audit_logs() {
  sep "INCIDENT — WEB / PHP / DB ERROR LOGS"
  local f source count=0
  local -a files=()
  # Prioritize target's error logs and global service logs.
  if [ -n "$AUDIT_DOMAIN" ]; then
    files+=(/www/wwwlogs/"$AUDIT_DOMAIN".error.log /www/wwwlogs/"$AUDIT_DOMAIN"-error_log /var/log/nginx/"$AUDIT_DOMAIN".error.log /var/log/apache2/"$AUDIT_DOMAIN"-error.log /var/log/nginx/domains/"$AUDIT_DOMAIN".error.log /var/log/apache2/domains/"$AUDIT_DOMAIN".error.log /var/log/httpd/domains/"$AUDIT_DOMAIN".error.log /var/www/httpd-logs/"$AUDIT_DOMAIN".error.log /var/www/*/data/logs/"$AUDIT_DOMAIN".error.log /var/www/vhosts/system/"$AUDIT_DOMAIN"/logs/{proxy_error_log,error_log})
  fi
  files+=(/www/wwwlogs/nginx_error.log /www/server/nginx/logs/error.log /var/log/nginx/error.log /www/server/apache/logs/error_log /www/server/apache/logs/error.log /var/log/apache2/error.log /var/log/httpd/error_log /usr/local/lsws/logs/error.log /www/server/php/*/var/log/php-fpm.log /var/log/php*fpm.log /var/log/php-fpm/error.log /www/server/data/*.err /var/log/mysql/error.log /var/log/mariadb/mariadb.log)
  files+=(/www/wwwlogs/*.error.log /www/wwwlogs/*-error_log /var/log/nginx/*error*.log /var/log/apache2/*error*.log /var/log/httpd/*error* /var/log/php/*fpm*.log /var/log/nginx/domains/*.error.log /var/log/apache2/domains/*.error.log /var/log/httpd/domains/*.error.log /var/www/httpd-logs/*.error.log /var/www/*/data/logs/*.error.log /var/www/vhosts/system/*/logs/{proxy_error_log,error_log} /usr/local/apache/logs/error_log /etc/apache2/logs/error_log /usr/local/lsws/logs/stderr.log)
  declare -A seen=()
  for f in "${files[@]}"; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    [ -z "${seen[$f]+x}" ] || continue; seen["$f"]=1
    if (( count >= AUDIT_MAX_FILES )); then echo "[!] log file cap ($AUDIT_MAX_FILES); use AUDIT_DOMAIN or increase AUDIT_MAX_FILES"; break; fi
    ((count+=1))
    echo "--- $f ($(stat -c 'mtime=%y bytes=%s' "$f" 2>/dev/null)) ---"
    # Bounded tail, then filter; timestamps remain intact. Avoid printing
    # query strings (often moderation tokens), long request bodies or raw configs.
    audit_cmd tail -n 300 "$f" | grep -iE 'error|warn|crit|alert|emerg|fatal|failed|refused|timeout|timed out|denied|oom|killed|max_children|server reached|segfault|shutdown|ready for connections|starting|captcha|recaptcha|rewrite|permission denied|primary script unknown' | tail -n "$AUDIT_LOG_LINES" | cut -c1-1200
  done
  echo "--- recent rotated plain-text service logs (.1; if present) ---"
  for f in /www/wwwlogs/nginx_error.log.1 /var/log/nginx/error.log.1 /var/log/apache2/error.log.1 /var/log/httpd/error_log.1 /usr/local/lsws/logs/error.log.1 /var/log/mysql/error.log.1; do
    [ -r "$f" ] && [ -f "$f" ] || continue
    echo "[$f]"; audit_cmd tail -n 300 "$f" | grep -iE 'error|warn|crit|failed|refused|timeout|oom|killed|shutdown' | tail -n 10 | cut -c1-1000
  done
  echo "--- key upstream failures across site error logs (last 300 lines/file, capped) ---"
  # Bound file count and work; keep source names so the affected vhost is clear.
  count=0
  for f in /www/wwwlogs/*.error.log /var/log/nginx/*error*.log /var/log/nginx/domains/*.error.log /var/log/httpd/domains/*.error.log /var/log/apache2/domains/*.error.log /var/www/httpd-logs/*.error.log /var/www/vhosts/system/*/logs/proxy_error_log; do
    [ -r "$f" ] && [ -f "$f" ] || continue
    ((count+=1)); [ "$count" -le 100 ] || { echo "[!] upstream scan limited to 100 logs"; break; }
    audit_cmd tail -n 300 "$f" | grep -iE 'connect\(\) failed|upstream timed out|no live upstreams|upstream prematurely closed|SSL_do_handshake|no such file or directory.*upstream' | tail -n 2 | sed "s|^|$f: |" | cut -c1-900
  done | head -n 60
  echo "--- application/component errors (site and app logs, last 300 lines/file, cap 100; summary only) ---"
  count=0; seen=()
  local app_domain
  for f in "${AUDIT_APP_LOG_PATHS[@]}" "${files[@]}" /var/www/httpd-logs/*.error.log /var/log/nginx/domains/*.error.log /var/www/vhosts/system/*/logs/{proxy_error_log,error_log}; do
    [ -r "$f" ] && [ -f "$f" ] || continue
    [ -z "${seen[$f]+x}" ] || continue; seen["$f"]=1
    ((count+=1)); [ "$count" -le 100 ] || { echo "[!] application log scan limited to 100 logs"; break; }
    app_domain=${AUDIT_APP_LOG_DOMAIN[$f]:-unknown}
    if [ "$app_domain" = unknown ]; then app_domain=$(audit_log_domain "$f"); fi
    audit_cmd tail -n 300 "$f" | audit_app_log_signals "$f" "$app_domain"
  done
  echo "APP_LOG_SUMMARY checked=$((count>100?100:count)) (log observations, not full incident history)"
}
audit_tuning() {
  sep "INCIDENT — PHP POOLS / DB MEMORY LIMITS / PANEL CONFIG METADATA"
  local f
  for f in /www/server/php/*/sbin/php-fpm; do
    [ -x "$f" ] || continue
    echo "--- aaPanel FPM binary $f (version/startup warnings) ---"
    audit_cmd "$f" -v 2>&1 | head -n 8 | cut -c1-1000
  done | head -n 40
  for f in /www/server/php/*/etc/php-fpm.conf /www/server/php/*/etc/php-fpm.d/*.conf /www/server/php/*/etc/pool.d/*.conf /etc/php/*/fpm/php-fpm.conf /etc/php/*/fpm/pool.d/*.conf /etc/php-fpm.conf /etc/php-fpm.d/*.conf /opt/remi/php*/root/etc/php-fpm.d/*.conf /opt/plesk/php/*/etc/php-fpm.d/*.conf /opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf /usr/local/php*/etc/php-fpm.d/*.conf; do
    [ -f "$f" ] || continue
    grep -HiE '^[[:space:]]*(\[[^]]+\]|(include|listen|pm|pm\.(max_children|start_servers|min_spare_servers|max_spare_servers|max_requests|process_idle_timeout)|process\.max|request_terminate_timeout|request_slowlog_timeout|slowlog|error_log)[[:space:]]*=)' "$f" | head -n 20
  done | head -n 120
  for f in /www/server/php/*/etc/php.ini /etc/php/*/fpm/php.ini /etc/php.ini /opt/plesk/php/*/etc/php.ini /opt/cpanel/ea-php*/root/etc/php.ini /usr/local/php*/lib/php.ini; do
    [ -f "$f" ] || continue
    grep -HiE '^[[:space:]]*(memory_limit|max_execution_time|opcache\.memory_consumption)[[:space:]]*=' "$f"
  done | head -n 40
  for f in /etc/my.cnf /etc/my.cnf.d/*.cnf /etc/mysql/my.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /www/server/mysql/my.cnf; do
    [ -f "$f" ] || continue
    grep -HiE '^[[:space:]]*(!include(dir)?[[:space:]]|\[(mysqld|mariadb|server)\]|(max_connections|innodb_buffer_pool_size|key_buffer_size|sort_buffer_size|join_buffer_size|read_buffer_size|read_rnd_buffer_size|tmp_table_size|max_heap_table_size|table_open_cache|thread_cache_size|performance_schema|log_error|socket|port)[[:space:]]*=)' "$f"
  done | head -n 70
  # Per-site script handlers on aaPanel (not the whole application config).
  for f in /www/server/panel/vhost/apache/*.conf /www/server/panel/vhost/openlitespeed/detail/*.conf; do
    [ -f "$f" ] || continue
    grep -HiE '^[[:space:]]*(<VirtualHost|ServerName|SetHandler|scriptHandler|add[[:space:]]+lsapi|extprocessor|path[[:space:]]+/[^[:space:]]*lsphp)' "$f" | head -n 8
  done | head -n 100
  echo "--- web-server configuration timestamps (mtime is not proof of who changed it) ---"
  for f in /www/server/nginx/conf/nginx.conf /www/server/apache/conf/httpd.conf /etc/nginx/nginx.conf /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /www/server/apache/conf/extra/badbots.conf /www/server/apache/conf/extra/badbots-test.conf; do
    [ -f "$f" ] && stat -c '%y %n' "$f"
  done
  if [ -n "$AUDIT_DOMAIN" ]; then
    for f in /www/server/panel/vhost/{nginx,apache}/"$AUDIT_DOMAIN".conf /www/server/panel/vhost/openlitespeed/detail/"$AUDIT_DOMAIN".conf; do
      [ -f "$f" ] || continue
      stat -c '%y %n' "$f"
      grep -HiE '^[[:space:]]*(proxy_pass|fastcgi_pass|SetHandler|scriptHandler|extprocessor|address|path[[:space:]]+/[^[:space:]]*lsphp|add[[:space:]]+lsapi|ServerName|server_name|<VirtualHost)' "$f" | head -n 25
    done
  fi
}

# ---------- Bounded access-log analysis (not full traffic accounting) ----------
audit_bot_traffic() {
  sep "INCIDENT — TRAFFIC / BOTS / HTTP STATUS (sampled access logs)"
  local d="$AUDIT_DOMAIN" f count=0
  local -a candidates=()
  if [ -n "$d" ]; then
    candidates+=(/www/wwwlogs/"$d".log /var/log/nginx/domains/"$d".log /var/log/apache2/domains/"$d".log /var/log/httpd/domains/"$d".log /var/www/httpd-logs/"$d".access.log /var/www/vhosts/system/"$d"/logs/{proxy_access_ssl_log,proxy_access_log,access_ssl_log,access_log} /usr/local/apache/domlogs/"$d" /usr/local/apache/domlogs/"$d"-ssl_log /etc/apache2/logs/domlogs/"$d" /var/www/*/data/logs/"$d".access.log)
  fi
  candidates+=(/www/wwwlogs/*.log /var/log/nginx/domains/*.log /var/log/apache2/domains/*.log /var/log/httpd/domains/*.log /var/www/httpd-logs/*.access.log /var/www/*/data/logs/*.access.log /var/www/vhosts/system/*/logs/proxy_access_ssl_log /var/www/vhosts/system/*/logs/proxy_access_log /var/www/vhosts/system/*/logs/access_ssl_log /var/www/vhosts/system/*/logs/access_log /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access* /usr/local/lsws/logs/access.log /usr/local/apache/domlogs/* /etc/apache2/logs/domlogs/*)
  declare -A seen=()
  echo "At most $AUDIT_BOT_FILES files, last $AUDIT_BOT_LINES lines each; not a full traffic census."
  echo "IP may be a reverse proxy/CDN; UA may be spoofed; traffic from one IP/UA is not proof of an attack."
  echo "Logs prioritized by explicit target and modification time; proxy/backend logs may overlap. Do not sum across layers."
  # Sort bounded candidates by target and freshness. A busy vhost must not be
  # hidden by earlier alphabetical entries or rotated files.
  local priority mtime identity
  local -A seen_inode=()
  while IFS=$'\t' read -r priority mtime f; do
    [ -n "$f" ] || continue
    [ -r "$f" ] && [ -f "$f" ] || continue
    case "${f##*/}" in *error*|*err*|*sslcache*|*bytes*|*.gz|*.zip|*.1|*.bak|*.old) continue ;; esac
    [ -z "${seen[$f]+x}" ] || continue; seen["$f"]=1
    identity=$(stat -Lc '%d:%i' "$f" 2>/dev/null || true)
    if [ -n "$identity" ]; then
      [ -z "${seen_inode[$identity]+x}" ] || continue
      seen_inode["$identity"]=1
    fi
    if (( count >= AUDIT_BOT_FILES )); then echo "[!] access-log file cap reached; set AUDIT_DOMAIN or raise AUDIT_BOT_FILES"; break; fi
    ((count+=1))
    echo "--- $f ---"
    echo "LOG_META $(stat -Lc 'mtime=%y bytes=%s' "$f" 2>/dev/null || true)"
    audit_cmd tail -n "$AUDIT_BOT_LINES" "$f" | audit_access_sample
    local sample_rc=$?
    [ "$sample_rc" -eq 0 ] || echo "[!] access-log sample incomplete (exit=$sample_rc)"
  done < <(
    # Bash 4.2/4.3 can misparse case patterns inside process substitution.
    for f in "${candidates[@]}"; do
      [ -f "$f" ] && [ -r "$f" ] || continue
      if [[ ${f##*/} == *error* || ${f##*/} == *err* || ${f##*/} == *sslcache* || ${f##*/} == *bytes* || ${f##*/} == *.gz || ${f##*/} == *.zip || ${f##*/} == *.1 || ${f##*/} == *.bak || ${f##*/} == *.old ]]; then continue; fi
      if [[ $f == *$'\t'* || $f == *$'\n'* ]]; then continue; fi
      priority=0
      if [ -n "$d" ]; then
        if [[ $f == */"$d".log || $f == */"$d".access.log || $f == */"$d" || $f == */"$d"-ssl_log || $f == */"$d"/logs/* ]]; then priority=1; fi
      fi
      mtime=$(stat -Lc %Y "$f" 2>/dev/null || echo 0)
      printf '%s\t%s\t%s\n' "$priority" "$mtime" "$f"
    done | sort -t $'\t' -k1,1nr -k2,2nr -k3,3
  )
  [ "$count" -gt 0 ] || echo "No readable known access logs; custom log formats/paths or disabled logging may require manual checks."
}
audit_access_sample() {
  # Common/combined logs: IP ... [date] "METHOD path HTTP/x" status bytes "ref" "UA"
  # Do not emit request query, referrer, cookies or bodies. Classifications are
  # heuristics; public search engines and legitimate APIs can match them.
  awk -F '"' '
    # Only emit controlled browser-family/version and known route names.
    # Never print arbitrary User-Agent strings, query parameters, or URLs.
    function profile(u,  b,os,v) {
      if(u~/windows nt/)os="Windows"
      else if(u~/android/)os="Android"
      else if(u~/iphone|ipad/)os="iOS"
      else if(u~/macintosh|mac os x/)os="macOS"
      else if(u~/linux/)os="Linux"
      else os="Other"
      if(match(u,/(edg|edga|edgios)\/[0-9.]+/))b="Edge"
      else if(match(u,/yabrowser\/[0-9.]+/))b="YaBrowser"
      else if(match(u,/(opr|opera)\/[0-9.]+/))b="Opera"
      else if(match(u,/(chrome|crios)\/[0-9.]+/))b="Chrome"
      else if(match(u,/(firefox|fxios)\/[0-9.]+/))b="Firefox"
      else if(u~/safari/ && match(u,/version\/[0-9.]+/))b="Safari"
      else return ""
      v=substr(u,RSTART,RLENGTH);sub(/^.*\//,"",v)
      if(length(v)>24 || v !~ /^[0-9]+([.][0-9]+)*$/)return ""
      return b "/" v " os=" os
    }
    {
      split($1,pre,/ +/); ip=pre[1]
      split($2,r,/ +/); method=r[1]; path=r[2]; sub(/\?.*/,"",path)
      post=$3; sub(/^ +/,"",post); split(post,a,/ +/); code=a[1]
      if(ip !~ /^[0-9a-fA-F:.]+$/ || method !~ /^(GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|CONNECT|PROPFIND)$/ || code !~ /^[1-5][0-9][0-9]$/) {bad++;next}
      n++; ips[ip]++; status[code]++
      if(match($1,/\[[^]]+\]/)){ts=substr($1,RSTART+1,RLENGTH-2);if(!first)first=ts;last=ts;minute=substr(ts,1,17);minutes[minute]++}
      ua=tolower($6); label="browser/other"
      if(ua ~ /googlebot|bingbot|yandexbot|duckduckbot|baiduspider/)label="search crawler (unverified)"
      else if(ua ~ /bot|spider|crawler|scrapy|semrush|ahrefs|mj12bot/)label="bot/crawler UA"
      else if(ua ~ /curl|wget|python-requests|go-http-client|httpx|libwww|zgrab|nmap|masscan/)label="automation/scanner UA"
      else if(ua==""||ua=="-")label="empty UA"
      uas[label]++
      methods[method]++
      if(label=="search crawler (unverified)"){
        if(ua~/googlebot/)search["Googlebot"]++
        else if(ua~/yandexbot/)search["YandexBot"]++
        else search["other"]++
      }
      dyn=(path ~ /[.]php(\/|$)/ || path ~ /(^|\/)wp-json(\/|$)/ || r[2] ~ /[?&]rest_route=/)
      if(dyn)dynamic++
      if(label=="browser/other" && (p=profile(ua))!=""){
        profiles[p]++
        key=p SUBSEP ip
        if(!(key in profile_ip)){profile_ip[key]=1;profile_unique[p]++}
        if(dyn)profile_dyn[p]++
      }
      if(path ~ /(^|\/)xmlrpc\.php$/)ep["xmlrpc.php"]++
      else if(path ~ /(^|\/)wp-login\.php$/)ep["wp-login.php"]++
      else if(path ~ /(^|\/)wp-json(\/|$)/ || r[2] ~ /[?&]rest_route=/)ep["WordPress REST API"]++
      else if(path ~ /(^|\/)wp-admin(\/|$)/)ep["wp-admin"]++
      else if(path ~ /(^|\/)(\.env|\.git|phpmyadmin|wp-config\.php|\.aws)(\/|$)/)ep["sensitive-path probes"]++
      else if(path ~ /(^|\/)(viewforum|viewtopic|memberlist|search|posting|ucp|faq|feed)[.]php$/){
        route=path;sub(/^.*\//,"",route);ep["forum/" route]++
      }
      if(code+0>=500 || code=="499")problem[ip]++
    }
    END{
      printf "parsed=%d unparsed=%d first=%s last=%s\n",n,bad,first,last
      if(!n)exit
      for(k in status)printf "STATUS %s %d\n",k,status[k]
      for(k in uas)printf "UA_CLASS %d %s\n",uas[k],k
      for(k in ep)printf "ENDPOINT %d %s\n",ep[k],k
      for(k in methods)printf "METHOD %s %d\n",k,methods[k]
      for(k in search)printf "SEARCH_UA %s %d (unverified)\n",k,search[k]
      for(k in ips)unique++
      printf "TRAFFIC_SUMMARY unique_ips=%d dynamic_hint=%d/%d (PHP/REST paths only)\n",unique,dynamic,n
      suspicious=0;groups=0
      for(k in profiles){
        if(profiles[k]>=20 && profile_unique[k]>=20 && profile_unique[k]*2>=profiles[k] && profile_dyn[k]*2>=profiles[k]){
          suspicious+=profiles[k];groups++
        }
      }
      printf "DISTRIBUTED_BROWSER_SIGNAL groups=%d requests=%d/%d share=%.1f%% (heuristic; not proof or a blocklist)\n",groups,suspicious,n,100*suspicious/n
      for(j=1;j<=6;j++){
        best="";v=-1
        for(k in profiles)if(profiles[k]>v || (profiles[k]==v && k<best)){best=k;v=profiles[k]}
        if(best=="")break
        printf "BROWSER_PROFILE %d unique_ips=%d dynamic=%d %s\n",profiles[best],profile_unique[best],profile_dyn[best]+0,best
        delete profiles[best]
      }
      for(k in ips)printf "IP %d %s (499/5xx=%d)\n",ips[k],k,problem[k]+0
      for(k in minutes)printf "MINUTE %d %s\n",minutes[k],k
    }' | awk '
      /^IP /{i++;ip[i]=$0;next}
      /^MINUTE /{m++;mins[m]=$0;next}
      {print}
      END{
        for(k=1;k<=10&&k<=i;k++){best=0;v=-1;for(j=1;j<=i;j++)if(ip[j]!=""){split(ip[j],a," ");if(a[2]+0>v){best=j;v=a[2]+0}}if(best){print ip[best];ip[best]=""}}
        best="";v=-1;for(j=1;j<=m;j++){split(mins[j],a," ");if(a[2]+0>v){v=a[2]+0;best=mins[j]}}if(best)print "Peak sampled requests/min:",best
      }'
}

# ---------- Current pressure (bounded; no SQL text or config secrets) ----------
# cgroup v2: report this process's visible cgroup, not the host totals.
# Ancestor limits may be tighter; do not infer availability from an unknown
# mount or a v1 hierarchy. memory working set is an approximation.
# Find controller paths from mountinfo + /proc/self/cgroup, including
# non-root mount roots and combined cpu,cpuacct mounts. Never source files.
audit_cgroup_path() {
  local controller="$1" cgfile="$2" mounts="$3"
  awk -F: -v c="$controller" '
    FNR==NR {
      if(c=="v2"&&$1=="0"&&$2==""){rel=$3;found=1}
      else {n=split($2,a,",");for(i=1;i<=n;i++)if(a[i]==c){rel=$3;found=1}}
      next
    }
    found {
      n=split($0,a," ");sep=0;for(i=7;i<=n;i++)if(a[i]=="-"){sep=i;break}
      if(!sep)next
      if(c=="v2"){if(a[sep+1]!="cgroup2")next}
      else {if(a[sep+1]!="cgroup")next;ok=0;m=split(a[sep+3],opts,",");for(i=1;i<=m;i++)if(opts[i]==c)ok=1;if(!ok)next}
      root=a[4];mp=a[5]
      # Paths with escapes are deliberately not interpreted.
      if(root~/\\|(^|\/)\.\.(\/|$)/||mp~/\\|(^|\/)\.\.(\/|$)/||rel~/\\|(^|\/)\.\.(\/|$)/||rel!~/^\//||mp!~/^\//)next
      if(root=="/")suffix=rel
      else if(rel==root)suffix="/"
      else if(index(rel,root "/")==1)suffix=substr(rel,length(root)+1)
      else if(rel=="/")suffix="/" # cgroup namespace mounted at its own root
      else next
      sub(/\/$/,"",mp);if(suffix=="/")suffix=""
      print mp suffix;exit
    }' "$cgfile" "$mounts"
}
audit_cgroup_snapshot() {
  local cgfile="${1:-/proc/self/cgroup}" mounts="${2:-/proc/self/mountinfo}"
  local dir cpu acct mem pids version
  dir=$(audit_cgroup_path v2 "$cgfile" "$mounts")
  if [ -n "$dir" ] && [ -r "$dir/cgroup.controllers" ]; then
    version=2;cpu="$dir";acct="$dir";mem="$dir";pids="$dir"
  else
    version=1
    cpu=$(audit_cgroup_path cpu "$cgfile" "$mounts")
    acct=$(audit_cgroup_path cpuacct "$cgfile" "$mounts")
    mem=$(audit_cgroup_path memory "$cgfile" "$mounts")
    pids=$(audit_cgroup_path pids "$cgfile" "$mounts")
  fi
  awk -v ver="$version" -v cd="$cpu" -v ad="$acct" -v md="$mem" -v pd="$pids" '
    function first(dir,file, x,path){if(dir=="")return "-";path=dir "/" file;if((getline x < path)>0){close(path);return x}close(path);return "-"}
    function metric(dir,file,key, x,a,path){if(dir=="")return "-";path=dir "/" file;while((getline x < path)>0){split(x,a," ");if(a[1]==key){close(path);return a[2]}}close(path);return "-"}
    function num(x){return x~/^[0-9]+([.][0-9]+)?$/}
    BEGIN{
      split(first("/proc","uptime"),t," ")
      if(ver==2){
        split(first(cd,"cpu.max"),cpu," ");q=cpu[1];p=cpu[2];u=metric(ad,"cpu.stat","usage_usec")
        mc=first(md,"memory.current");ml=first(md,"memory.max");cache=metric(md,"memory.stat","inactive_file")
        oom=metric(md,"memory.events","oom");kill=metric(md,"memory.events","oom_kill");fail=metric(md,"memory.events","max")
      }else{
        q=first(cd,"cpu.cfs_quota_us");p=first(cd,"cpu.cfs_period_us");u=first(ad,"cpuacct.usage");if(num(u))u=sprintf("%.0f",u/1000)
        if(q=="-1")q="max"
        mc=first(md,"memory.usage_in_bytes");ml=first(md,"memory.limit_in_bytes");if(num(ml)&&ml>=1152921504606846976)ml="max"
        cache=metric(md,"memory.stat","total_inactive_file");if(!num(cache))cache=metric(md,"memory.stat","inactive_file")
        oom="-";kill=metric(md,"memory.oom_control","oom_kill");fail=first(md,"memory.failcnt")
      }
      th=metric(cd,"cpu.stat","nr_throttled");pc=first(pd,"pids.current");pl=first(pd,"pids.max")
      if(num(q)&&q>0&&num(p)&&p>0||num(ml)||num(pl)||num(kill)&&kill>0||num(fail)&&fail>0)
        printf "CGROUP_SAMPLE time=%s quota=%s period=%s usage_usec=%s throttled=%s memory_current=%s memory_max=%s inactive_file=%s pids_current=%s pids_max=%s version=%s oom=%s oom_kill=%s memory_limit_events=%s\n",t[1],q,p,u,th,mc,ml,cache,pc,pl,ver,oom,kill,fail
    }'
}
audit_cgroup_summary() {
  awk '
    function val(key, i,a){for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]==key)return a[2]}return ""}
    function num(x){return x~/^[0-9]+([.][0-9]+)?$/}
    /^CGROUP_SAMPLE /{
      t=val("time");q=val("quota");p=val("period");u=val("usage_usec");th=val("throttled")
      m=val("memory_current");ml=val("memory_max");c=val("inactive_file");pc=val("pids_current");pl=val("pids_max");ver=val("version");kill=val("oom_kill");oom=val("oom");fail=val("memory_limit_events")
      if(++n==1){bt=t;bu=u;bq=q;bp=p;bth=th;bkill=kill}
    }
    END{
      if(!n)exit
      cpu="unknown";mem="unknown";pid="unknown";delta="unknown"
      if(n>=2&&num(t)&&num(bt)&&t-bt>=0.5&&num(q)&&q>0&&num(p)&&p>0&&q==bq&&p==bp&&num(u)&&num(bu)&&u>=bu)
        cpu=sprintf("%.1f",100*(u-bu)/((t-bt)*1000000*q/p))
      if(n>=2&&num(th)&&num(bth)&&th>=bth)delta=sprintf("%.0f",th-bth)
      if(num(m)&&num(ml)&&ml>0&&num(c))mem=sprintf("%.1f",100*(m>c?m-c:0)/ml)
      if(num(pc)&&num(pl)&&pl>0)pid=sprintf("%.1f",100*pc/pl)
      kd="unknown";if(n>=2&&num(kill)&&num(bkill)&&kill>=bkill)kd=sprintf("%.0f",kill-bkill)
      printf "LIVE_CGROUP cpu_quota_pct=%s mem_working_pct=%s pids_pct=%s throttle_events_delta=%s version=%s oom_kill_total=%s oom_kill_delta=%s oom_total=%s memory_limit_events=%s (visible cgroup; memory working set approx; counters lifetime; ancestor limits may differ)\n",cpu,mem,pid,delta,ver==""?"unknown":ver,num(kill)?kill:"unknown",kd,num(oom)?oom:"unknown",num(fail)?fail:"unknown"
    }'
}
audit_runtime_pressure() {
  sep "INCIDENT — LIVE LOAD / DATABASE CONTENTION"
  local cores load snapshot rc bin sql cg_before cg_after
  cg_before=$(audit_cgroup_snapshot)
  cores=$(nproc 2>/dev/null || echo unknown)
  load=$(cat /proc/loadavg 2>/dev/null || true)
  printf 'LOAD_SNAPSHOT vcpu=%s loadavg=%s\n' "$cores" "$load"
  if has vmstat; then
    snapshot=$(audit_cmd vmstat 1 5 2>&1); rc=$?
    printf '%s\n' "$snapshot"
    if [ "$rc" -eq 0 ]; then
      printf '%s\n' "$snapshot" | awk '
        /^[[:space:]]*[0-9]/ {
          if(++rows==1)next
          if(NF<17)next
          n++; busy+=$13+$14; idle+=$15; wait+=$16; steal+=$17
          runq+=$1; blocked+=$2
        }
        END{if(n)printf "LIVE_CPU samples=%d busy_avg=%.1f%% idle_avg=%.1f%% iowait_avg=%.1f%% steal_avg=%.1f%% runq_avg=%.1f blocked_avg=%.1f (first cumulative row excluded)\n",n,busy/n,idle/n,wait/n,steal/n,runq/n,blocked/n
          else print "LIVE_CPU unavailable (unexpected vmstat format)"}'
    else echo "[!] vmstat unavailable (exit=$rc)"; fi
  else echo "LIVE_CPU unavailable (vmstat missing)"; fi
  cg_after=$(audit_cgroup_snapshot)
  if [ -n "$cg_before" ] && [ -n "$cg_after" ]; then
    printf '%s\n%s\n' "$cg_before" "$cg_after"
    printf '%s\n%s\n' "$cg_before" "$cg_after" | audit_cgroup_summary
  fi
  if has free; then audit_cmd free -m; fi
  if has ss; then audit_cmd ss -s; fi
  echo "--- process snapshot (CPU is lifetime average, not instantaneous) ---"
  ps -eo pid,user,comm,pcpu,pmem --sort=-pcpu 2>/dev/null | head -n 12
  bin=$(audit_bin /www/server/mysql/bin/mariadb /www/server/mysql/bin/mysql mariadb mysql || true)
  if [ -n "$bin" ]; then
    sql="SELECT CASE WHEN DB IS NULL THEN '(none)' WHEN DB REGEXP '^[A-Za-z0-9_.-]+$' THEN DB ELSE '(other)' END AS db, COMMAND, COALESCE(STATE,'') AS state, COUNT(*) AS total FROM information_schema.PROCESSLIST WHERE ID <> CONNECTION_ID() GROUP BY db,COMMAND,state ORDER BY total DESC LIMIT 20"
    snapshot=$(audit_cmd "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "$sql" 2>/dev/null); rc=$?
    if [ "$rc" -eq 0 ]; then
      if [ -n "$snapshot" ]; then
        printf '%s\n' "$snapshot" | awk -F '\t' 'NF==4 && $4~/^[0-9]+$/ {printf "DB_ACTIVITY db=%s command=%s state=%s count=%d\n",$1,$2,$3,$4}'
      else echo "DB_ACTIVITY no other sessions visible"; fi
      echo "DB_ACTIVITY snapshot only; visibility depends on SQL privileges; top 20 groups."
      snapshot=$(audit_cmd "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "SHOW GLOBAL STATUS LIKE 'Innodb_row_lock_current_waits'" 2>/dev/null) || snapshot=""
      printf '%s\n' "$snapshot" | awk '$1=="Innodb_row_lock_current_waits"&&$2~/^[0-9]+$/{print "DB_LOCK_CURRENT " $2}'
    else echo "DB_ACTIVITY unavailable (local socket/auth/SQL failure; no retry)"; fi
  fi
}
# ---------- Control-plane diagnostics: local panel access, package state, firewall drift ----------
# Registered default ports are hints, not proof of panel ownership. Explicit
# ports and known on-disk config values are preferred; never eval/source configs.
audit_panel_port_ok() {
  [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}
AUDIT_PANEL_PORT=${AUDIT_PANEL_PORT:-}
AUDIT_PANEL_HOST=${AUDIT_PANEL_HOST:-}
if [ -n "$AUDIT_PANEL_PORT" ] && ! audit_panel_port_ok "$AUDIT_PANEL_PORT"; then
  echo "[!] AUDIT_PANEL_PORT must be a TCP port (1-65535)." >&2; exit 2
fi
if [ -n "$AUDIT_PANEL_HOST" ] && ! audit_domain_ok "$AUDIT_PANEL_HOST"; then
  echo "[!] AUDIT_PANEL_HOST must be a hostname without scheme/path/port." >&2; exit 2
fi
[ -z "$AUDIT_PANEL_PORT" ] || AUDIT_PANEL_PORT=$((10#$AUDIT_PANEL_PORT))
AUDIT_PANEL_HOST=${AUDIT_PANEL_HOST,,}

audit_panel_config_port() {
  local file="$1" value
  [ -r "$file" ] && [ -f "$file" ] || return 1
  value=$(awk '
    /^[[:space:]]*#/ {next}
    /^[[:space:]]*(port|BACKEND_PORT)[[:space:]]*=/ {
      sub(/^[^=]*=[[:space:]]*/, ""); gsub(/["\047[:space:]]/, ""); if(/^[0-9]+$/){print;exit}
    }
    /^[[:space:]]*[0-9]+[[:space:]]*$/ {gsub(/[[:space:]]/,"");print;exit}
  ' "$file")
  audit_panel_port_ok "$value" || return 1
  printf '%s\n' "$((10#$value))"
}

audit_panel_registry() {
  [ ! -d /usr/local/fastpanel2 ] || echo 'FASTPANEL|8888|https|fastpanel2-ngin'
  [ ! -d /usr/local/hestia ] || echo "HestiaCP|$(audit_panel_config_port /usr/local/hestia/conf/hestia.conf || echo 8083)|https|hestia-nginx"
  [ ! -d /usr/local/mgr5 ] || echo 'ISPmanager|1500|https|ihttpd'
  [ ! -d /usr/local/directadmin ] || echo "DirectAdmin|$(audit_panel_config_port /usr/local/directadmin/conf/directadmin.conf || echo 2222)|https|directadmin"
  [ ! -d /www/server/panel ] || echo "aaPanel|$(audit_panel_config_port /www/server/panel/data/port.pl || echo 8888)|https|BT-Panel|bt-panel"
  [ ! -d /usr/local/vesta ] || echo 'VestaCP|8083|https|vesta-nginx'
  [ ! -d /usr/local/psa ] || echo 'Plesk|8443|https|sw-cp-server'
  if [ -d /usr/local/cpanel ]; then
    echo 'cPanel|2083|https|cpsrvd'; echo 'WHM|2087|https|cpsrvd'
  fi
  [ ! -d /usr/local/CyberCP ] || echo 'CyberPanel|8090|https|lscpd'
  if [ -d /home/clp ] || [ -d /etc/cloudpanel ] || has clpctl; then echo 'CloudPanel|8443|https|cloudpanel'; fi
  [ ! -d /etc/webmin ] || echo "Webmin/Virtualmin|$(audit_panel_config_port /etc/webmin/miniserv.conf || echo 10000)|https|miniserv"
  [ ! -d /home/keyhelp ] || echo 'KeyHelp|443|https|keyhelp'
  return 0
}

audit_panel_listener_ports() {
  # The registry regex is authored above, never read from configuration.
  # Restrict auto-detection to identifiable panel processes and cap per panel.
  local pattern="$1"
  [ "$TCP_OK" = 1 ] || return 0
  printf '%s\n' "$TCP_LISTEN" | awk -v p="$pattern" '
    $0 ~ ("users:.*\\(\"(" p ")\"") {
      a=$4; sub(/^.*:/,"",a); if(a~/^[0-9]+$/)print a
    }' | sort -nu | head -n 4
}

audit_panel_http() {
  local name="$1" scheme="$2" host="$3" port="$4" address="$5" path="$6" mode="$7"
  local result rc code url_authority="$host:$port"
  local AUDIT_TIMEOUT=$((AUDIT_PANEL_TIMEOUT+2))
  local args=(curl -q --noproxy '*' -sS --connect-timeout 3 --max-time "$AUDIT_PANEL_TIMEOUT")
  # Local diagnostic probe only: separate transport/API response from trust.
  # Never send credentials, store bodies, follow redirects, or use an unknown URL.
  if [ "$mode" = LOCAL ]; then
    [ "$scheme" != https ] || args+=(-k)
  fi
  if [[ "$mode" = LOCAL || "$mode" = TLS_VERIFY ]]; then
    if ! audit_curl_pin "$host" "$port" "$address" "$port"; then
      printf 'PANEL %s %s %s://%s:%s%s => NOT CHECKED (curl cannot safely pin local endpoint)\n' "$name" "$mode" "$scheme" "$host" "$port" "$path"
      return 2
    fi
  fi
  result=$(audit_cmd "${args[@]}" -o /dev/null -w 'HTTP %{http_code} connect=%{time_connect}s ttfb=%{time_starttransfer}s total=%{time_total}s bytes=%{size_download}' "$scheme://$url_authority$path" 2>&1); rc=$?
  code=$(printf '%s\n' "$result" | sed -nE 's/.*HTTP ([0-9]{3}).*/\1/p' | tail -n1)
  printf 'PANEL %s %s %s://%s:%s%s => %s [%s]\n' "$name" "$mode" "$scheme" "$host" "$port" "$path" "$(printf '%s' "$result" | tr '\r\n' ' ' | cut -c1-300)" "$(audit_http_classify "${code:-000}" "$rc")"
  return "$rc"
}

audit_panel_hostnames() {
  local name="$1" f
  if [ -n "$AUDIT_PANEL_HOST" ]; then echo "$AUDIT_PANEL_HOST"; return; fi
  # FASTPANEL keeps its panel vhosts separately from customer sites.
  # For other panels an explicit AUDIT_PANEL_HOST avoids guessing site domains.
  if [ "$name" = FASTPANEL ]; then
    for f in /usr/local/fastpanel2-nginx/vhosts/*.conf; do
      [ -f "$f" ] || continue
      awk '$1=="server_name" {for(i=2;i<=NF;i++){n=$i;sub(/;.*/,"",n);print n}}' "$f"
    done | while IFS= read -r f; do audit_domain_ok "$f" && printf '%s\n' "$f"; done | sort -u | head -n 2
  fi
  return 0
}

audit_panel_logs() {
  local name="$1" f count=0
  local -a files=()
  case "$name" in
    FASTPANEL) files=(/var/log/fastpanel2/fastpanel2.error.log /var/log/fastpanel2/fast.log /var/log/fastpanel2/updater.log /var/log/fastpanel2/fastpanel2.log);;
    HestiaCP) files=(/usr/local/hestia/log/system.log /usr/local/hestia/log/error/system.log /usr/local/hestia/log/nginx-error.log);;
    ISPmanager) files=(/usr/local/mgr5/var/ispmgr.log /usr/local/mgr5/var/ihttpd.log /var/log/ispmgr.log);;
    DirectAdmin) files=(/var/log/directadmin/error.log /var/log/directadmin/errortaskq.log);;
    aaPanel) files=(/www/server/panel/logs/error.log /www/server/panel/logs/panel.log);;
    VestaCP) files=(/usr/local/vesta/log/system.log /usr/local/vesta/log/nginx-error.log);;
    Plesk) files=(/var/log/plesk/panel.log /var/log/sw-cp-server/error_log);;
    cPanel) files=(/usr/local/cpanel/logs/error_log /usr/local/cpanel/logs/license_log);;
    CyberPanel) files=(/usr/local/lscp/logs/error.log /home/cyberpanel/error-logs.txt);;
    CloudPanel) files=(/home/clp/logs/error.log /var/log/cloudpanel/error.log);;
    Webmin/Virtualmin) files=(/var/webmin/miniserv.error /var/log/webmin/miniserv.error);;
    KeyHelp) files=(/var/log/keyhelp/error.log);;
  esac
  for f in "${files[@]}"; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    ((count+=1))
    echo "--- PANEL LOG $name $f ($(stat -c 'mtime=%y bytes=%s' "$f" 2>/dev/null)) ---"
    # No access logs, request bodies or routine commands. Query strings removed
    # before global redaction. Log excerpts can be historical, not proof of now.
    audit_cmd tail -n 400 "$f" | grep -iE 'error|warn|fatal|timeout|timed out|refused|failed|license|licence|upstream|candidate version|nothing to update|number of update exceeded|migration|database.*locked|disk.*full|no space' | tail -n "$AUDIT_LOG_LINES" | sed -E 's/\?[^[:space:]"\047]+/?[REDACTED]/g' | cut -c1-900
  done
  [ "$count" -ne 0 ] || echo "PANEL LOG $name: no known readable logs (not proof there are no errors)"
}

audit_panel_health() {
  sep "INCIDENT — CONTROL PANEL / HTTP API / TLS"
  local registry name port scheme proc owned address host p path rc probe_count=0 start=$SECONDS
  local hosts probe_scheme initial fallback api_result
  local TCP_LISTEN TCP_OK=0
  TCP_LISTEN=$(audit_cmd ss -H -lntp 2>/dev/null) && TCP_OK=1
  registry=$(audit_panel_registry)
  if [ -n "$AUDIT_PANEL_PORT" ]; then registry+=$'\n'"Custom|$AUDIT_PANEL_PORT|https|"; fi
  if [ -z "$registry" ]; then echo "No known panel detected; use AUDIT_PANEL_PORT for a custom panel."; return 0; fi
  echo "Local probes only; a local 200 is not proof of external reachability or authentication. HTTP/TLS probe budget: ${AUDIT_PANEL_BUDGET}s, per request: ${AUDIT_PANEL_TIMEOUT}s (budget checked between probes)."
  echo "TLS verification by IP can fail normally if the certificate is issued for a DNS name; supply AUDIT_PANEL_HOST to check that hostname."
  while IFS='|' read -r name port scheme proc; do
    [ -n "$name" ] || continue
    echo "PANEL DETECTED $name candidate_port=$port (default/config hint)"
    owned=""
    [ -z "$proc" ] || owned=$(audit_panel_listener_ports "$proc")
    for p in $(printf '%s\n%s\n' "$port" "$owned" | sort -nu); do
      audit_panel_port_ok "$p" || continue
      echo "PANEL LISTENER $name port=$p: $(printf '%s\n' "$TCP_LISTEN" | awk -v p="$p" '$4~(":"p"$"){print;f=1} END{if(!f)print "not present or unavailable"}' | head -n 2 | cut -c1-350 | tr '\n' ' ')"
      address=$(audit_front_address "$p") || continue
      if [ "$address" = 127.0.0.1 ] && ! printf '%s\n' "$TCP_LISTEN" | awk -v p="$p" '$4==("127.0.0.1:"p)||$4==("0.0.0.0:"p)||$4==("*:"p){f=1}END{exit !f}'; then
        if printf '%s\n' "$TCP_LISTEN" | awk -v p="$p" '$4==("[::]:"p)||$4==("[::1]:"p){f=1}END{exit !f}'; then address='[::1]'; fi
      fi
      [ "${SKIP_HTTP:-0}" != 1 ] && has curl || continue
      ((probe_count+=1)); if [ "$probe_count" -gt 16 ] || (( SECONDS-start >= AUDIT_PANEL_BUDGET )); then echo "PANEL probe cap/budget reached"; break; fi
      probe_scheme=$scheme
      initial=$(audit_panel_http "$name" "$scheme" "$address" "$p" "$address" / LOCAL); rc=$?
      printf '%s\n' "$initial"
      # Some panels expose a plain HTTP management/app port (e.g. 7777).
      if [ "$scheme" = https ] && [ "$rc" = 35 ] && ((SECONDS-start < AUDIT_PANEL_BUDGET)); then
        fallback=$(audit_panel_http "$name" http "$address" "$p" "$address" / LOCAL); rc=$?
        printf '%s\n' "$fallback"
        if [ "$rc" = 0 ] && [[ "$fallback" =~ HTTP[[:space:]][1-5][0-9][0-9] ]]; then
          probe_scheme=http
          echo "PANEL PROTOCOL $name port=$p plaintext HTTP responded; HTTPS handshake failed; skipping redundant TLS certificate checks (not proof of panel failure)"
        fi
      fi
      if [ "$name" = FASTPANEL ] && { [ "$p" = "$port" ] || [ "$p" = "$AUDIT_PANEL_PORT" ]; }; then
        for path in /resource/public/settings /resource/menu_logo /license/status; do
          (( SECONDS-start < AUDIT_PANEL_BUDGET )) || { echo "PANEL API probe budget reached"; break; }
          api_result=$(audit_panel_http "$name" "$probe_scheme" "$address" "$p" "$address" "$path" LOCAL || true)
          printf '%s\n' "$api_result"
          if [ "$path" = /license/status ] && [[ "$api_result" == *'[TIMEOUT]'* ]]; then
            echo "PANEL FINDING FASTPANEL license/status timeout: check installed/candidate panel versions and updater logs; not proof of an expired license"
          fi
        done
      fi
      [ "$probe_scheme" = https ] || continue
      hosts=$(audit_panel_hostnames "$name")
      [ -n "$hosts" ] || hosts="$address"
      while IFS= read -r host; do
        [ -n "$host" ] || continue
        (( SECONDS-start < AUDIT_PANEL_BUDGET )) || { echo "PANEL TLS probe budget reached"; break; }
        if audit_domain_ok "$host" && [ "${SKIP_NET:-0}" != 1 ] && has getent; then
          local dns
          dns=$(audit_cmd getent ahosts "$host" 2>/dev/null | awk '{print $1}' | sort -u | head -n 6 | paste -sd, -)
          echo "PANEL DNS $host: ${dns:-NO DNS ANSWER (resolver error or missing record)}"
        fi
        audit_panel_http "$name" https "$host" "$p" "$address" / TLS_VERIFY || true
        if has openssl && has timeout; then
          echo "PANEL CERTIFICATE $name $host:$p (served certificate metadata)"
          local -a sni=(); if audit_domain_ok "$host"; then sni=(-servername "$host"); fi
          timeout -k 1s 5s openssl s_client -connect "$address:$p" "${sni[@]}" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null | head -n 8
        fi
      done <<< "$hosts"
    done
    if [ "$name" = FASTPANEL ] && [ "${SKIP_HTTP:-0}" != 1 ] && has curl && (( SECONDS-start < AUDIT_PANEL_BUDGET )); then
      # A root request to the API process can legitimately be 404. Test an actual
      # public endpoint instead, to isolate reverse-proxy vs backend failures.
      if [[ "$(audit_local_port_status 127.0.0.1 5501)" == LISTENER* ]]; then
        audit_panel_http "$name-backend" http 127.0.0.1 5501 127.0.0.1 /resource/public/settings LOCAL || true
      fi
    fi
    audit_panel_logs "$name"
  done <<< "$registry"
  echo "HTTP 404 on a panel/API route can be normal after an upgrade or on a secret login path."
}

audit_package_health() {
  sep "INCIDENT — PACKAGE MANAGER / INTERRUPTED UPDATES"
  local result rc installed manager
  local AUDIT_TIMEOUT=$AUDIT_PACKAGE_TIMEOUT
  if has dpkg; then
    result=$(audit_cmd dpkg --audit 2>&1); rc=$?
    if [ "$rc" = 0 ] && [ -z "$result" ]; then echo "PACKAGE dpkg audit: clean"; echo "PACKAGE_STATE check=dpkg status=ok"
    else
      echo "PACKAGE dpkg audit (exit=$rc):"; printf '%s\n' "$result" | head -n 40
      if [ "$rc" = 0 ]; then echo "PACKAGE_STATE check=dpkg status=needs_review"
      elif [ "$rc" = 124 ] || [ "$rc" = 137 ] || [ "$rc" = 125 ]; then echo "PACKAGE_STATE check=dpkg status=unavailable"
      else echo "PACKAGE_STATE check=dpkg status=error"; fi
    fi
    echo "--- installed panel and related package versions/status ---"
    installed=$(audit_cmd dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 2>/dev/null | grep -Ei ' (fastpanel2[^ ]*|hestia[^ ]*|vesta[^ ]*|ispmanager[^ ]*|isp-system[^ ]*|directadmin[^ ]*|plesk[^ ]*|psa[^ ]*|sw-cp-server[^ ]*|webmin[^ ]*|cloudpanel[^ ]*|mysql-(server|client)[^ ]*|mariadb-(server|client)[^ ]*) ' | head -n 60)
    printf '%s\n' "$installed" | sed '/^$/d;s/^/PACKAGE INSTALLED /'
    if has apt-get; then
      # Simulation only. No refresh, install/upgrade, lock deletion or repair.
      result=$(audit_cmd apt-get -s -o Debug::NoLocking=1 check 2>&1); rc=$?
      echo "PACKAGE apt dependency check exit=$rc"; printf '%s\n' "$result" | head -n 35
      if [ "$rc" = 0 ]; then echo "PACKAGE_STATE check=apt status=ok"
      elif [ "$rc" = 124 ] || [ "$rc" = 137 ] || [ "$rc" = 125 ]; then echo "PACKAGE_STATE check=apt status=unavailable"
      else echo "PACKAGE_STATE check=apt status=needs_review"; fi
      echo "PACKAGE_NOTE repository freshness, downloads and installer-specific dependencies not verified by simulation"
      if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && [ "$rc" -ne 137 ]; then
        echo "--- repair simulation only (no package removals permitted) ---"
        audit_cmd apt-get -s -o Debug::NoLocking=1 --no-remove --fix-broken install 2>&1 | head -n 40
      fi
    fi
    if has apt-cache; then
      echo "--- package candidates (existing local cache; no apt update) ---"
      local -a packages=()
      mapfile -t packages < <(printf '%s\n' "$installed" | awk '$2~/^[a-z0-9][a-z0-9+.:_-]*$/{print $2}' | head -n 25)
      if ((${#packages[@]})); then
        audit_cmd apt-cache policy "${packages[@]}" 2>/dev/null | awk '
          /^[^[:space:]].*:$/ {p=$0;sub(/:$/,"",p)}
          /^[[:space:]]+Installed:/ {installed=$2}
          /^[[:space:]]+Candidate:/ {print "PACKAGE CANDIDATE",p,"installed=" installed,"candidate=" $2}
        '
      fi
    fi
    if has apt-mark; then audit_exec apt-mark showhold; fi
  elif has rpm; then
    echo "--- installed RPM panel/package versions ---"
    installed=$(audit_cmd rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' 2>/dev/null | grep -Ei '^(fastpanel2|hestia|vesta|ispmanager|directadmin|plesk|psa|sw-cp-server|webmin|cloudpanel|mysql-(server|client)|mariadb-(server|client))' | head -n 60)
    printf '%s\n' "$installed" | awk 'NF==3{print $1 "-" $2 "." $3}'
    manager=
    if has dnf; then manager=dnf
    elif has yum; then manager=yum; fi
    if [ -n "$manager" ]; then
      if [ "$manager" = dnf ]; then result=$(audit_cmd dnf -C check --dependencies 2>&1); rc=$?
      else result=$(audit_cmd yum -C check dependencies 2>&1); rc=$?; fi
      echo "PACKAGE $manager dependency check exit=$rc"
      if [ "$rc" = 0 ]; then echo "PACKAGE_STATE check=$manager status=ok"; elif [ "$rc" = 124 ] || [ "$rc" = 137 ] || [ "$rc" = 125 ]; then echo "PACKAGE_STATE check=$manager status=unavailable"; else echo "PACKAGE_STATE check=$manager status=needs_review"; fi
      printf '%s\n' "$result" | head -n 40
      local -a rpm_names=()
      mapfile -t rpm_names < <(printf '%s\n' "$installed" | awk '$1~/^[A-Za-z0-9][A-Za-z0-9+._-]*$/{print $1}' | sort -u | head -n 40)
      if (("${#rpm_names[@]}")); then
        echo "--- RPM available updates (cache only; no metadata refresh or package transaction) ---"
        result=$(audit_cmd "$manager" -C -q check-update "${rpm_names[@]}" 2>&1); rc=$?
        echo "PACKAGE $manager cached update check exit=$rc (100=updates available; 0=no updates reported; other=unavailable/error)"
        if [ "$rc" = 100 ] || [ "$rc" = 0 ]; then
          awk 'NR==FNR{if(NF==3)old[$1 "." $3]=$2;next}
            $1 in old && NF==3 && $2~/^[[:alnum:].:+_~-]+$/ && $3~/^[@[:alnum:].:_-]+$/ {
              print "PACKAGE CANDIDATE " $1 " installed=" old[$1] " candidate=" $2 " repo=" $3
            }' <(printf '%s\n' "$installed") <(printf '%s\n' "$result") | head -n 40
          echo "PACKAGE note: cached repository metadata can be missing, stale or incomplete; confirm candidates with a manual refresh before updating."
          printf '%s\n' "$result" | grep -Ei 'error|warning|fail|skip|not available|no cache|ignoring' | head -n 15 || true
        else printf '%s\n' "$result" | head -n 35; fi
      fi
    fi
  else echo "PACKAGE dependency audit unavailable for this package manager"; fi
  if has lslocks; then
    echo "--- visible package-manager locks (no lock file deletion) ---"
    audit_cmd lslocks -n -o COMMAND,PID,PATH 2>/dev/null | grep -E '/(apt|dpkg|rpm|dnf|yum)/|/var/lib/dpkg/lock|/var/lib/rpm/\.rpm.lock' | head -n 12 | sed 's/^/PACKAGE_LOCK /'
  fi
}


# Local SQL metadata only; no credentials, schema names or table contents printed.
# Hex encoding makes the sorted digest unambiguous even for unusual SQL names.
audit_mysql_inventory() {
  local bin="$1" rows rc count fingerprint
  [ -n "$bin" ] || { echo "DB INVENTORY mysql unavailable (no client)"; return 0; }
  rows=$(audit_cmd "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names --raw -e "SELECT HEX(SCHEMA_NAME) FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME NOT IN ('information_schema','mysql','performance_schema','sys')" </dev/null 2>/dev/null); rc=$?
  if [ "$rc" != 0 ]; then echo "DB INVENTORY mysql unavailable (local SQL metadata query exit=$rc; no password requested)"; return 0; fi
  if printf '%s\n' "$rows" | grep -Ev '^([0-9A-Fa-f]{2})*$' | grep -q .; then
    echo "DB INVENTORY mysql unavailable (unexpected metadata format)"; return 0
  fi
  rows=$(printf '%s\n' "$rows" | sed '/^$/d' | LC_ALL=C sort -u)
  count=$(printf '%s\n' "$rows" | sed '/^$/d' | wc -l)
  fingerprint=unavailable
  if has sha256sum; then fingerprint=$(printf '%s\n' "$rows" | sed '/^$/d' | sha256sum | awk '{print $1}'); fi
  printf 'DB INVENTORY mysql visible_non_system_schemas=%s sha256=%s (names only; includes panel databases; visibility depends on SQL privileges)\n' "$count" "$fingerprint"
}

audit_fw_allow_signatures() {
  # Compare only straightforward TCP/UDP ACCEPT rules, normalizing optional
  # protocol match modules and implicit any-addresses. Unknown/complex rules
  # are omitted rather than falsely declaring a mismatch or blocked port.
  awk -v chain="$1" '
    $1=="-A" && $2==chain {
      proto=port=target=iface=""; src=dst="any"; ok=1
      for(i=3;i<=NF;i++){
        k=$i
        if(k=="-p"){proto=$(++i)}
        else if(k=="--dport"){port=$(++i)}
        else if(k=="-j"){target=$(++i)}
        else if(k=="-s"){src=$(++i)}
        else if(k=="-d"){dst=$(++i)}
        else if(k=="-i"){iface=$(++i)}
        else if(k=="-m"){m=$(++i);if(m!="tcp"&&m!="udp")ok=0}
        else ok=0
      }
      if(src=="0.0.0.0/0"||src=="::/0")src="any"
      if(dst=="0.0.0.0/0"||dst=="::/0")dst="any"
      if(ok && target=="ACCEPT" && proto~/^(tcp|udp)$/ && port~/^[0-9]+(:[0-9]+)?$/)
        print proto,port,"src=" src,"dst=" dst,"in=" (iface==""?"any":iface)
    }' | sort -u
}
audit_fw_compare() {
  local family="$1" chain="$2" saved="$3" live="$4" expected actual missing extra
  expected=$(printf '%s\n' "$saved" | audit_fw_allow_signatures "$chain")
  actual=$(printf '%s\n' "$live" | audit_fw_allow_signatures "$chain")
  missing=$(comm -23 <(printf '%s\n' "$expected" | sed '/^$/d') <(printf '%s\n' "$actual" | sed '/^$/d'))
  extra=$(comm -13 <(printf '%s\n' "$expected" | sed '/^$/d') <(printf '%s\n' "$actual" | sed '/^$/d'))
  if [ -z "$expected" ] && [ -z "$actual" ]; then
    echo "FIREWALL $family no comparable simple ACCEPT rules in $chain"
    return 0
  fi
  if [ -n "$missing" ]; then
    while IFS= read -r rule; do echo "FIREWALL DRIFT $family saved ACCEPT missing in live $chain: $rule"; done <<< "$missing"
  else echo "FIREWALL $family: no missing simple saved ACCEPT signatures in $chain"; fi
  if [ -n "$extra" ]; then
    while IFS= read -r rule; do echo "FIREWALL DRIFT $family live ACCEPT not in saved $chain: $rule"; done <<< "$extra"
  fi
  echo "FIREWALL note: signature mismatch is evidence of drift, not a full packet verdict; other chains/backends may allow or drop traffic."
}
audit_firewall_port_rules() {
  # Match exact port tokens in dport/dports expressions and retain chain names.
  # Ranges, sets, interfaces and rule order can require a manual packet trace.
  local ports="$1"
  awk -v ports="$ports" '
    BEGIN {n=split(ports,a,/[^0-9]+/); for(i=1;i<=n;i++)if(a[i]!="")wanted[a[i]]=1}
    /^[[:space:]]*table /{table=$0}
    /^[[:space:]]*chain /{chain=$0}
    {
      for(i=1;i<NF;i++)if($i=="--dport"||$i=="--dports"||$i=="dport"){
        value=$(i+1)
        if(value=="{"){value="";j=i+2;while(j<=NF&&$j!="}")value=value " " $(j++)}
        m=split(value,b,/[^0-9]+/)
        for(j=1;j<=m;j++)if(b[j] in wanted){
          if($1=="-A")print "FIREWALL port=" b[j],$0
          else print "FIREWALL port=" b[j],table,chain,$0
          break
        }
      }
    }'
}
audit_firewalld_compare() {
  local zone="$1" type="$2" runtime="$3" permanent="$4" missing extra
  local rt perm
  rt=$(printf '%s\n' "$runtime" | tr '[:space:]' '\n' | sed '/^$/d' | sort -u)
  perm=$(printf '%s\n' "$permanent" | tr '[:space:]' '\n' | sed '/^$/d' | sort -u)
  missing=$(comm -23 <(printf '%s\n' "$perm" | sed '/^$/d') <(printf '%s\n' "$rt" | sed '/^$/d'))
  extra=$(comm -13 <(printf '%s\n' "$perm" | sed '/^$/d') <(printf '%s\n' "$rt" | sed '/^$/d'))
  if [ -n "$missing" ]; then echo "FIREWALL DRIFT firewalld zone=$zone permanent $type missing in runtime: $(echo "$missing" | paste -sd, -)"; fi
  if [ -n "$extra" ]; then echo "FIREWALL DRIFT firewalld zone=$zone runtime-only $type: $(echo "$extra" | paste -sd, -)"; fi
}
audit_firewall_health() {
  sep "INCIDENT — FIREWALL / SAVED VS LIVE"
  local family bin chain file stored live rc zone active mode ports registry name port scheme proc type runtime permanent rt_rc perm_rc
  local TCP_LISTEN TCP_OK=0
  TCP_LISTEN=$(audit_cmd ss -H -lntp 2>/dev/null) && TCP_OK=1
  registry=$(audit_panel_registry)
  ports="$AUDIT_PANEL_PORT"
  while IFS='|' read -r name port scheme proc; do
    [ -n "$name" ] || continue
    ports+=" $port"
    [ -z "$proc" ] || ports+=" $(audit_panel_listener_ports "$proc")"
  done <<< "$registry"
  if has ufw; then
    active=$(audit_cmd ufw status 2>&1)
    printf '%s\n' "$active" | head -n 25
    if [[ "$active" == "Status: active"* ]]; then
      for family in IPv4 IPv6; do
        if [ "$family" = IPv4 ]; then bin=iptables; chain=ufw-user-input; file=/etc/ufw/user.rules
        else bin=ip6tables; chain=ufw6-user-input; file=/etc/ufw/user6.rules; fi
        if ! has "$bin" || [ ! -r "$file" ]; then echo "FIREWALL $family saved/live comparison unavailable"; continue; fi
        live=$(audit_cmd "$bin" -S "$chain" 2>&1); rc=$?
        if [ "$rc" -ne 0 ]; then echo "FIREWALL $family live $chain unavailable (exit=$rc)"; continue; fi
        stored=$(audit_cmd cat "$file" 2>/dev/null); rc=$?
        [ "$rc" = 0 ] || { echo "FIREWALL $family saved rules unavailable"; continue; }
        echo "FIREWALL $family saved source=$file $(stat -c 'mtime=%y' "$file" 2>/dev/null)"
        audit_fw_compare "$family" "$chain" "$stored" "$live" | head -n 60
        echo "--- $family live user rules (bounded) ---"; printf '%s\n' "$live" | head -n 30
      done
    else echo "FIREWALL UFW inactive or status unavailable; no saved/live comparison"; fi
  fi
  for bin in iptables ip6tables; do
    has "$bin" || continue
    audit_exec "$bin" --version
    echo "--- $bin live INPUT policy/jumps (bounded) ---"; audit_cmd "$bin" -S INPUT 2>&1 | head -n 35
    if has "$bin-save" && [ -n "${ports//[[:space:]]/}" ]; then
      echo "--- $bin panel-port rules across filter chains (bounded; exact tokens only) ---"
      audit_cmd "$bin-save" -t filter 2>/dev/null | audit_firewall_port_rules "$ports" | head -n 35 | cut -c1-600
    fi
  done
  echo "--- persistent firewall source metadata (not proof of load order) ---"
  for file in /etc/ufw/user.rules /etc/ufw/user6.rules /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/nftables.conf; do
    [ -f "$file" ] || continue
    stat -c '%n mtime=%y bytes=%s' "$file" 2>/dev/null
  done
  if audit_systemd; then
    for mode in ufw netfilter-persistent nftables firewalld; do
      echo "FIREWALL service $mode enabled=$(audit_cmd systemctl is-enabled "$mode" 2>/dev/null || true) active=$(audit_cmd systemctl is-active "$mode" 2>/dev/null || true)"
    done
  fi
  if has iptables && audit_cmd iptables -S fastpanel_rules >/dev/null 2>&1; then
    echo "--- active FASTPANEL chain (bounded) ---"; audit_cmd iptables -nvL fastpanel_rules --line-numbers 2>&1 | head -n 45
  fi
  if has firewall-cmd && [ "$(audit_cmd firewall-cmd --state 2>/dev/null)" = running ]; then
    echo "--- firewalld active zones and runtime/permanent port/service lists ---"
    active=$(audit_cmd firewall-cmd --get-active-zones 2>/dev/null)
    printf '%s\n' "$active" | head -n 24
    while IFS= read -r zone; do
      [[ "$zone" =~ ^[A-Za-z0-9_-]+$ ]] || continue
      for type in ports services; do
        runtime=$(audit_cmd firewall-cmd --zone="$zone" --list-"$type" 2>&1); rt_rc=$?
        permanent=$(audit_cmd firewall-cmd --permanent --zone="$zone" --list-"$type" 2>&1); perm_rc=$?
        printf 'FIREWALL firewalld zone=%s runtime %s=%s (exit=%s)\n' "$zone" "$type" "$runtime" "$rt_rc"
        printf 'FIREWALL firewalld zone=%s permanent %s=%s (exit=%s)\n' "$zone" "$type" "$permanent" "$perm_rc"
        if [ "$rt_rc" = 0 ] && [ "$perm_rc" = 0 ]; then
          audit_firewalld_compare "$zone" "$type" "$runtime" "$permanent"
        fi
      done
    done < <(printf '%s\n' "$active" | awk '/^[^[:space:]]/{print $1}' | head -n 5)
  fi
  if has nft; then
    echo "--- nftables input hook policies (not a complete evaluation) ---"
    audit_cmd nft list ruleset 2>/dev/null | awk '/^[[:space:]]*table /{t=$0} /^[[:space:]]*chain /{c=$0} /hook input/{print t,c,$0}' | head -n 20
    if [ -n "${ports//[[:space:]]/}" ]; then
      echo "--- nftables panel-port rules (bounded; exact tokens only) ---"
      audit_cmd nft list ruleset 2>/dev/null | audit_firewall_port_rules "$ports" | head -n 35 | cut -c1-600
    fi
  fi
}


# ---------- Adaptive incident engine (v4.0 experimental) ----------
# Rules consume bounded primary observations. Never execute log contents.
# All dispatch targets and command arguments are authored here.
audit_incident_plan() {
  LC_ALL=C awk -v mode="$AUDIT_MODE" -v focus="$AUDIT_FOCUS" '
    function add(id,why){if(!(id in seen)){seen[id]=1;order[++n]=id;reason[id]=why}}
    function val(key, i,a){for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]==key)return a[2]}return ""}
    function pct(x,a){split(x,a,"/");return a[2]>0?100*a[1]/a[2]:-1}
    /^## /{sec=$0;next}
    sec ~ /IPC \/ KERNEL/ && /^IPC_SEM /{if(pct(val("arrays"))>=75||pct(val("semaphores"))>=75)add("ipc","semaphore capacity")}
    sec ~ /IPC \/ KERNEL/ && /^IPC_LOG / && val("mutex_signals")+0>0 {mutex=1}
    sec ~ /IPC \/ KERNEL/ && /^KERNEL_FINDING /{if($0~/conntrack/)add("network","conntrack capacity");else if($0~/file handle/)add("resources","file handles")}
    sec ~ /SERVICES \/ AUTOSTART/ && /^SERVICE_FINDING /{
      if($2~/^(httpd|apache2|nginx|lshttpd|lsws|php.*fpm)/)add("web","web service failure or restart loop")
      if($2~/^(httpd|apache2)/)apache=1
      if($2~/^(mysql|mysqld|mariadb|postgresql)/)add("database","database service failure")
      if($2~/^(ssh|sshd)\./)add("ssh","SSH service failure")
      if($2~/^(docker|containerd)\./)add("docker","container runtime service failure")
      add("history","service failure or restart loop")
    }
    sec ~ /PACKAGE MANAGER/ && /^PACKAGE_STATE / && $0~/status=(needs_review|error|busy)( |$)/ {add("packages","package manager state requires review")}
    sec ~ /PACKAGE MANAGER/ && /^PACKAGE_LOCK / {add("packages","package-manager lock observed")}
    sec ~ /^## DOCKER$/ && /^DOCKER_STATE / && $0~/status=(error|timeout)( |$)/ {add("docker","local Docker API unavailable")}
    sec ~ /^## DOCKER$/ && /^DOCKER_PROBLEMS count=[1-9][0-9]*$/ {add("docker","restarting or unhealthy container observed")}
    sec ~ /LIVE LOAD/ && /^LIVE_CGROUP / {if(val("cpu_quota_pct")+0>=80||val("mem_working_pct")+0>=85||val("pids_pct")+0>=80){add("resources","visible cgroup CPU/memory/PID pressure");add("history","compare pressure with retained history")}if(val("oom_kill_total")+0>0){add("resources","cgroup OOM kill counter");add("history","cgroup OOM history")}}
    sec ~ /LIVE LOAD/ && /^LIVE_CPU /{
      if(val("busy_avg")+0>=80||val("iowait_avg")+0>=15||val("steal_avg")+0>=10||val("blocked_avg")+0>=1){add("resources","CPU, IO or steal pressure");add("history","compare pressure with retained history")}
    }
    sec ~ /LIVE LOAD/ && /^DB_ACTIVITY db=/ && $0!~/command=Sleep / && tolower($0)~/state=.*(lock|waiting for)/ {add("database","database wait/lock snapshot");add("history","compare waits with historical workload")}
    sec ~ /LIVE LOAD/ && /^DB_LOCK_CURRENT [0-9]+$/ && $2+0>0 {add("database","current InnoDB row lock waits");add("history","compare waits with historical workload")}
    sec ~ /LIVE LOAD/ && /total.*used.*free.*available/{mem_header=1}
    sec ~ /LIVE LOAD/ && /^Mem:/ && mem_header && NF>=7 && $2>0 && $NF~/^[0-9]+$/ && 100*$NF/$2<10 {add("resources","low available memory");add("history","compare memory pressure with history")}
    sec ~ /WEB STACK/ && /^SITE RESULT / {if($0~/=(5[0-9][0-9]|000|ORIGIN_UNKNOWN)([\/ ]|$)|CONNECT_FAILURE|TIMEOUT/||($0~/http=NO_LISTENER/&&$0~/https=NO_LISTENER/))add("web","site or origin response failure")}
    sec ~ /WEB STACK/ && /=> NO MATCHING LISTENER|=> NO UNIX SOCKET|=> SOCKET EXISTS BUT NOT LISTENING/ {add("web","configured upstream not listening")}
    sec ~ /WEB STACK/ && /^SITE RESULT / && $0~/TLS_FAILURE/ {add("tls","TLS probe failure")}
    sec ~ /CONTROL PANEL/ && /^PANEL / && $0~/\[TIMEOUT\]|\[CONNECT FAILURE\]|HTTP 5[0-9][0-9]/ {add("web","management panel response failure")}
    sec ~ /CONTROL PANEL/ && /^PANEL / && $0~/\[TLS FAILURE\]/ {add("tls","panel TLS probe failure")}
    sec ~ /STORAGE \/ MEMORY/ && /^DISK_DEEP_REQUEST / {add("disk","explicit DEEP_DISK=1")}
    sec ~ /STORAGE \/ MEMORY|DISK \/ INODES/ && /^\[!\] (filesystem|inode usage)/ {add("disk","filesystem or inode pressure")}
    sec ~ /STORAGE \/ MEMORY|DISK \/ INODES/ && $1~/^\// && $5~/^[0-9]+%$/ && $5+0>=90 {add("disk","filesystem usage >=90%")}
    sec ~ /BOOT HISTORY/ && /Out of memory: Killed process|oom-kill|nf_conntrack.*table full/ {if($0~/conntrack/)add("network","historical conntrack saturation");else add("resources","historical OOM signal");add("history","retained kernel error")}
    sec ~ /WEB \/ PHP \/ DB ERROR/ && /^APP_ERROR / && $0~/category=(database_missing_table|database_connection|database_global_packet_denied|database_privilege)( |$)/ {add("database","sampled application database error")}
    sec ~ /WEB \/ PHP \/ DB ERROR/ && /^APP_DB_PACKET / {add("database","sampled denied global packet setting")}
    sec ~ /WEB \/ PHP \/ DB ERROR/ && /max_children|server reached MaxRequestWorkers/ {add("web","sampled worker saturation signal");add("resources","sampled worker saturation signal")}
    sec ~ /WEB \/ PHP \/ DB ERROR/ && /upstream timed out|connect\(\) failed.*upstream|upstream prematurely closed/ {add("web","sampled upstream error")}
    END{
      if(apache&&mutex)add("ipc","Apache failure plus sampled mutex errors")
      if(mode=="deep"){add("ipc","explicit deep mode");add("web","explicit deep mode");add("database","explicit deep mode");add("resources","explicit deep mode");add("disk","explicit deep mode");add("network","explicit deep mode");add("history","explicit deep mode");add("ssh","explicit deep mode");add("tls","explicit deep mode");add("packages","explicit deep mode");add("docker","explicit deep mode")}
      if(focus!=""){m=split(focus,f,",");for(i=1;i<=m;i++)add(f[i],"explicit focus")}
      # Critical dependencies first, deterministic order; no arbitrary commands.
      m=split("ipc web database resources disk network packages docker history ssh tls",p," ")
      for(i=1;i<=m;i++)if(p[i] in seen)print p[i] "\t" reason[p[i]]
    }' "$1"
}

# Deadline and command cap apply to the entire adaptive phase, not each module.
# timeout is mandatory here; no unbounded fallback. No network-active commands.
audit_adapt_cmd() {
  local label="$1"; shift
  local remain=$((AUDIT_ADAPT_DEADLINE-SECONDS)) limit rc
  if ! has timeout; then printf 'ADAPT_CHECK id=%s status=SKIPPED reason=no_timeout\n' "$label"; return 0; fi
  if ((remain<=1 || AUDIT_ADAPT_COUNT>=AUDIT_ADAPT_MAX_COMMANDS)); then
    printf 'ADAPT_CHECK id=%s status=SKIPPED reason=budget\n' "$label"; return 0
  fi
  if ! has "$1"; then printf 'ADAPT_CHECK id=%s status=SKIPPED reason=missing_tool\n' "$label"; return 0; fi
  ((AUDIT_ADAPT_COUNT+=1))
  limit=$AUDIT_ADAPT_TIMEOUT; ((limit<remain)) || limit=$((remain-1))
  printf 'ADAPT_COMMAND id=%s:' "$label"; printf ' %q' "$@"; printf '\n'
  timeout -k 1s "${limit}s" "$@" </dev/null 2>&1 | awk -v label="$label" 'BEGIN{cap=(label~/^net_counters_/?4096:1000)} NR<=12{print "ADAPT_DATA " substr($0,1,cap);next}{buf[(NR-13)%38]=substr($0,1,cap)} END{if(NR>50)printf "[!] adaptive output capped: %d middle lines omitted\n",NR-50;start=NR-37;if(start<13)start=13;for(i=start;i<=NR;i++)print "ADAPT_DATA " buf[(i-13)%38]}'
  rc=${PIPESTATUS[0]}
  if [ "$rc" = 0 ]; then printf 'ADAPT_CHECK id=%s status=OK\n' "$label"
  elif [ "$rc" = 124 ] || [ "$rc" = 137 ]; then printf 'ADAPT_CHECK id=%s status=TIMEOUT exit=%s\n' "$label" "$rc"
  else printf 'ADAPT_CHECK id=%s status=ERROR exit=%s\n' "$label" "$rc"; fi
  return 0
}

# Reuse the primary local-df evidence to prioritize pressured mountpoints.
# Paths are arguments only, never shell code. Skip non-directories/bind files.
audit_disk_scan_targets() {
  local report="$1" path
  local -a candidates=()
  if [ -r "$report" ]; then
    while IFS= read -r path; do
      [[ "$path" == /* && "$path" != *$'\r'* && "$path" != *\\* ]] || continue
      [ -d "$path" ] && [ ! -L "$path" ] || continue
      case "$path" in /proc|/proc/*|/sys|/sys/*) continue;; esac
      if has mountpoint && ! audit_cmd mountpoint -q -- "$path"; then continue; fi
      candidates+=("$path")
      (("${#candidates[@]}">=4)) && break
    done < <(awk '
      /^## /{sec=$0}
      sec~/STORAGE \/ MEMORY/ && /^\[!\] (filesystem|inode usage) >=[0-9]+%:/ {
        p=$0;sub(/^\[!\] (filesystem|inode usage) >=[0-9]+%:[[:space:]]*/,"",p)
        split(p,a,/[[:space:]]+/)
        if(a[5]!~/^[0-9]+%$/ || a[6]!~/^\//)next
        for(i=1;i<=5;i++)sub(/^[[:space:]]*[^[:space:]]+[[:space:]]*/,"",p)
        if(!seen[p]++)print p
      }' "$report")
  fi
  if (("${#candidates[@]}"==0)); then
    printf '%s\n' /var /home /www /root
  else
    printf '%s\n' "${candidates[@]}"
  fi
}
audit_adapt_module() {
  local module="$1" f bin day file tls_domain tls_port
  case "$module" in
    ipc)
      audit_adapt_cmd sem_limits sysctl kernel.sem
      audit_adapt_cmd sem_usage ipcs -us
      audit_adapt_cmd sem_owners ipcs -s
      audit_adapt_cmd sem_times ipcs -s -t
      if audit_systemd; then
        audit_adapt_cmd apache_state_httpd systemctl show httpd.service -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus
        audit_adapt_cmd apache_state_apache2 systemctl show apache2.service -p LoadState -p ActiveState -p SubState -p Result -p ExecMainStatus
      fi
      ;;
    web)
      audit_adapt_cmd web_listeners ss -lntp
      audit_adapt_cmd web_sockets ss -lxnp
      audit_adapt_cmd web_workers ps -eo pid,ppid,user,comm,state,wchan:24,rss --sort=-rss
      if audit_systemd; then
        audit_adapt_cmd web_journal journalctl -b -u httpd.service -u apache2.service -u nginx.service --no-pager -n 35 -o short-iso
      fi
      # More precise fixed-path samples; no entire configs or SQL text.
      for f in /var/log/httpd/error_log /var/log/apache2/error.log /var/log/nginx/error.log /var/log/php-fpm/error.log /var/log/php*fpm.log /var/log/php/*fpm*.log /www/server/php/*/var/log/php-fpm.log; do
        [ -r "$f" ] && [ -f "$f" ] || continue
        audit_adapt_cmd web_error_sample tail -n 25 "$f"
      done
      ;;
    packages)
      audit_adapt_cmd package_processes ps -eo pid,etime,comm
      if has lslocks; then
        audit_adapt_cmd package_locks bash -c 'lslocks -n -o COMMAND,PID,PATH | awk "/\/(apt|dpkg|rpm|dnf|yum)\//{print}"'
      fi
      if has dpkg; then
        audit_adapt_cmd package_dpkg dpkg --audit
        audit_adapt_cmd package_apt apt-get -s -o Debug::NoLocking=1 check
        audit_adapt_cmd package_docker_inventory dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 'docker*' 'containerd*' 'runc'
        if has apt-cache; then
          audit_adapt_cmd package_docker_candidates bash -c 'apt-cache policy docker.io docker-ce containerd containerd.io | awk "/^[^[:space:]].*:$/ || /^[[:space:]]+(Installed|Candidate):/"'
        fi
        if has apt-get && has dpkg-query; then
          audit_adapt_cmd package_docker_simulation bash -c 'if dpkg-query -W -f="\${db:Status-Abbrev}" docker-ce 2>/dev/null | grep -q "^ii"; then apt-get -s -o Debug::NoLocking=1 install docker.io; else echo "Not applicable: Docker CE not installed"; fi'
          echo "ADAPT_NOTE alternate Docker package simulation only: Remv rows are hypothetical, never executed; not proof of an installer failure"
        fi
        for f in /var/log/apt/history.log /var/log/apt/term.log /var/log/dpkg.log; do
          [ -r "$f" ] && [ -f "$f" ] || continue
          audit_adapt_cmd package_log_sample bash -c 'tail -n 180 "$1" | grep -Ei "^(Start-Date|End-Date|Error:|E:|W:|dpkg: error)|unmet dependencies|could not get lock|failed to fetch|unable to locate package|no installation candidate|no space left on device" | tail -n 30; exit 0' bash "$f"
        done
      elif has rpm; then
        audit_adapt_cmd package_rpm_runtime rpm -q docker-ce docker-ce-cli moby-engine containerd.io containerd runc
        if has dnf; then audit_adapt_cmd package_rpm_check dnf -C check --dependencies
        elif has yum; then audit_adapt_cmd package_rpm_check yum -C check dependencies; fi
      else echo "ADAPT_CHECK id=package_manager status=SKIPPED reason=unsupported_manager"; fi
      echo "ADAPT_NOTE no metadata refresh or package transaction performed; inspect actual installer log for exact failed command"
      ;;
    docker)
      if has docker && [ -S /var/run/docker.sock ]; then
        audit_adapt_cmd docker_version env -u DOCKER_HOST -u DOCKER_CONTEXT docker -H unix:///var/run/docker.sock version --format '{{.Server.Version}}'
        audit_adapt_cmd docker_status env -u DOCKER_HOST -u DOCKER_CONTEXT docker -H unix:///var/run/docker.sock ps -a --format '{{.Names}}\t{{.Status}}'
        audit_adapt_cmd docker_disk env -u DOCKER_HOST -u DOCKER_CONTEXT docker -H unix:///var/run/docker.sock system df
        if audit_systemd; then audit_adapt_cmd docker_journal journalctl -b -u docker.service -u containerd.service --no-pager -n 35 -o short-iso; fi
      else echo "ADAPT_CHECK id=docker_local_api status=SKIPPED reason=no_local_socket_or_client"; fi
      echo "ADAPT_NOTE local API only; registry reachability, image pull, container creation and application installation not tested"
      ;;
    database)
      bin=$(audit_bin /www/server/mysql/bin/mariadb /www/server/mysql/bin/mysql mariadb mysql || true)
      if [ -n "$bin" ]; then
        audit_adapt_cmd db_status "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running','Max_used_connections','Aborted_connects','Innodb_row_lock_current_waits','Innodb_row_lock_waits','Innodb_row_lock_time','Slow_queries','Uptime')"
        audit_adapt_cmd db_limits "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','innodb_lock_wait_timeout','wait_timeout','max_allowed_packet')"
        # Select only an advertised fixed table. Capture a bounded read once.
        local tables="" discovery=""
        # This command executes in a subshell, so account for it in the parent.
        if ((AUDIT_ADAPT_DEADLINE-SECONDS>2 && AUDIT_ADAPT_COUNT<AUDIT_ADAPT_MAX_COMMANDS)) && has timeout; then
          discovery=$(audit_adapt_cmd db_waits_discovery "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "SELECT CONCAT(LOWER(TABLE_SCHEMA),'.',LOWER(TABLE_NAME)) FROM information_schema.TABLES WHERE (TABLE_SCHEMA='information_schema' AND TABLE_NAME='INNODB_LOCK_WAITS') OR (TABLE_SCHEMA='performance_schema' AND TABLE_NAME='data_lock_waits')")
          if grep -q '^ADAPT_COMMAND id=db_waits_discovery:' <<< "$discovery"; then ((AUDIT_ADAPT_COUNT+=1)); fi
          printf '%s\n' "$discovery"
          if grep -Fqx 'ADAPT_CHECK id=db_waits_discovery status=OK' <<< "$discovery"; then tables=$(sed -n 's/^ADAPT_DATA //p' <<< "$discovery"); fi
        fi
        if grep -Fqx information_schema.innodb_lock_waits <<< "$tables"; then
          audit_adapt_cmd db_waits_legacy "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "SELECT COUNT(*) AS lock_waits FROM information_schema.INNODB_LOCK_WAITS"
        elif grep -Fqx performance_schema.data_lock_waits <<< "$tables"; then
          audit_adapt_cmd db_waits_modern "$bin" --protocol=socket --connect-timeout=3 --batch --skip-column-names -e "SELECT COUNT(*) AS lock_waits FROM performance_schema.data_lock_waits"
        else echo "ADAPT_CHECK id=db_waits status=SKIPPED reason=table_unavailable_or_budget"; fi
        echo "ADAPT_NOTE db lock-wait table availability depends on DB version/privileges; cumulative counters are not current rates."
      else echo "ADAPT_CHECK id=db_status status=SKIPPED reason=missing_client"; fi
      ;;
    resources)
      audit_adapt_cmd repeat_vmstat vmstat 1 6
      audit_adapt_cmd cpu_process_samples pidstat -u -r -d 1 3
      audit_adapt_cmd repeat_iostat iostat -xz 1 3
      audit_adapt_cmd resource_processes ps -eo pid,user,comm,state,pcpu,pmem,rss --sort=-rss
      audit_adapt_cmd file_handles cat /proc/sys/fs/file-nr
      ;;
    disk)
      audit_adapt_cmd disk_blocks df -l -P
      audit_adapt_cmd disk_inodes df -l -Pi
      # Only metadata for deleted open files, not paths or process arguments.
      audit_adapt_cmd deleted_open lsof -nP -a +L1 -Fpcfs
      # Potentially expensive scans run at reduced priority and under deadline.
      while IFS= read -r f; do
        [ -d "$f" ] || continue
        audit_adapt_cmd disk_top bash -c 'set -o pipefail; if command -v ionice >/dev/null 2>&1; then ionice -c3 nice -n 19 du -x -d1 "$1"; else nice -n 19 du -x -d1 "$1"; fi | sort -nr | sed -n "1,25p"' bash "$f"
        audit_adapt_cmd inode_top bash -c 'set -o pipefail; if command -v ionice >/dev/null 2>&1; then ionice -c3 nice -n 19 du --inodes -x -d1 "$1"; else nice -n 19 du --inodes -x -d1 "$1"; fi | sort -nr | sed -n "1,25p"' bash "$f"
      done < <(audit_disk_scan_targets "${AUDIT_ADAPT_PRIMARY:-/dev/null}")
      ;;
    network)
      audit_adapt_cmd net_interfaces ip -s link
      audit_adapt_cmd net_routes4 ip -4 route show
      audit_adapt_cmd net_routes6 ip -6 route show
      audit_adapt_cmd net_sockets ss -s
      audit_adapt_cmd net_counters_before cat /proc/net/snmp /proc/net/netstat
      if ((AUDIT_ADAPT_DEADLINE-SECONDS>3)); then audit_adapt_cmd net_sample_wait sleep 2; fi
      audit_adapt_cmd net_counters_after cat /proc/net/snmp /proc/net/netstat
      audit_adapt_cmd net_conntrack cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max
      echo "ADAPT_NOTE kernel counter deltas are aggregate observations; no per-destination or external reachability conclusion."
      ;;
    history)
      if audit_systemd; then audit_adapt_cmd recent_boot_errors journalctl -b -p err --no-pager -n 40 -o short-iso; fi
      # sar snapshots may belong to a prior month; show mtime and header.
      if has sar; then
        for day in "$(date +%d)" "$(date -d yesterday +%d 2>/dev/null || true)"; do
          [[ "$day" =~ ^[0-9]{2}$ ]] || continue
          file=""
          for f in "/var/log/sa/sa$day" "/var/log/sysstat/sa$day"; do [ -r "$f" ] && { file="$f"; break; }; done
          [ -n "$file" ] || continue
          audit_adapt_cmd sar_metadata stat -c '%n mtime=%y' "$file"
          audit_adapt_cmd sar_cpu sar -u -f "$file" -s 00:00:00
          audit_adapt_cmd sar_load sar -q -f "$file" -s 00:00:00
          audit_adapt_cmd sar_memory sar -r -f "$file" -s 00:00:00
        done
      else echo "ADAPT_CHECK id=sar_history status=SKIPPED reason=missing_tool"; fi
      ;;
    ssh)
      audit_adapt_cmd ssh_listeners ss -lntp
      audit_adapt_cmd ssh_config sshd -t
      if audit_systemd; then audit_adapt_cmd ssh_state systemctl show ssh.service sshd.service -p Id -p ActiveState -p SubState -p Result; fi
      audit_adapt_cmd ssh_firewall iptables -S INPUT
      audit_adapt_cmd ssh_bans fail2ban-client status sshd
      ;;
    tls)
      # Primary audit handles per-domain SNI and panel TLS. Do not make
      # unexpected external requests or invoke certificate renewal.
      audit_adapt_cmd tls_client openssl version
      audit_adapt_cmd tls_listeners ss -lntp
      if audit_systemd; then audit_adapt_cmd tls_timers systemctl list-timers --all --no-pager; fi
      tls_domain="$AUDIT_DOMAIN"; tls_port=443
      if [ -z "$tls_domain" ] && [ -n "${AUDIT_ADAPT_PRIMARY:-}" ]; then
        tls_domain=$(awk '/^## /{sec=$0} sec~/WEB STACK/&&/^SITE RESULT /&&/TLS_FAILURE/{print $3;exit}' "$AUDIT_ADAPT_PRIMARY")
      fi
      if [ -z "$tls_domain" ] && [ -n "$AUDIT_PANEL_HOST" ] && [ -n "$AUDIT_PANEL_PORT" ]; then tls_domain="$AUDIT_PANEL_HOST"; tls_port="$AUDIT_PANEL_PORT"; fi
      if [ "${SKIP_HTTP:-0}" = 1 ]; then echo "ADAPT_CHECK id=tls_certificate status=SKIPPED reason=skip_http"
      elif ! audit_domain_ok "$tls_domain"; then echo "ADAPT_CHECK id=tls_certificate status=SKIPPED reason=no_known_hostname"
      elif ! has openssl || ! has ss; then echo "ADAPT_CHECK id=tls_certificate status=SKIPPED reason=missing_tool"
      else
        # Resolve no external DNS. Only probe a unique local IPv4 listener with
        # the known hostname as SNI; never guess among multiple interfaces.
        audit_adapt_cmd tls_certificate bash -c '
          set -o pipefail
          host="$1"; port="$2"; wild=0
          declare -A addrset=()
          while read -r state rq sq bind rest; do
            [[ "$bind" == *:"$port" ]] || continue
            addr=${bind%:*}
            if [[ "$addr" == "*" || "$addr" == 0.0.0.0 ]]; then wild=1
            elif [[ "$addr" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then addrset[$addr]=1; fi
          done < <(ss -H -lnt)
          addr=""
          if (("${#addrset[@]}"==1)); then for a in "${!addrset[@]}"; do addr="$a"; done
          elif (("${#addrset[@]}"==0 && wild)); then addr=127.0.0.1; fi
          if [ -z "$addr" ]; then echo "No unique local IPv4 listener; certificate probe unavailable"; exit 3; fi
          printf "Local certificate candidate: %s via %s:%s (metadata only)\n" "$host" "$addr" "$port"
          openssl s_client -connect "$addr:$port" -servername "$host" </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates
        ' bash "$tls_domain" "$tls_port"
      fi
      echo "ADAPT_NOTE Local certificate metadata does not verify external routing, chain trust or hostname; see primary HTTP/TLS evidence."
      ;;
  esac
}

# Facts from recognized successful checks; sampled historical logs only
# trigger further read-only checks, never prove current causation.
audit_adapt_facts() {
  LC_ALL=C awk '
    function clear( k){for(k in row)delete row[k];nr=0}
    function val(key, i,a){for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]==key)return a[2]}return ""}
    function emit(k,v){printf "ADAPT_FACT %s=%s\n",k,v}
    function trigger(k,why){if(!tr[k]++)printf "ADAPT_TRIGGER module=%s reason=%s\n",k,why}
    function procnet(phase, i,key,h,v,n,j){
      for(i=1;i<nr;i++){
        n=split(row[i],h,/[[:space:]]+/)
        if(h[1]!="Tcp:" && h[1]!="TcpExt:" && h[1]!="Ip:")continue
        if(h[2]~/^[0-9]+$/)continue
        split(row[i+1],v,/[[:space:]]+/)
        if(v[1]!=h[1] || v[2]!~/^[0-9]+$/)continue
        for(j=2;j<=n;j++){
          key=h[1] h[j]
          if(key~/^Tcp:(RetransSegs|OutSegs|InErrs|AttemptFails|EstabResets)$|^TcpExt:(ListenDrops|ListenOverflows|TCPTimeouts|TCPBacklogDrop)$|^Ip:(InDiscards|OutDiscards)$/){
            if(v[j]!~/^[0-9]+$/)continue
            if(phase=="before")base[key]=v[j]+0
            else if(key in base && v[j]+0>=base[key])emit("net_delta_" key,v[j]-base[key])
          }
        }
      }
    }
    function finish(id, i,a,x,rows,busy,io,steal,mutex,worker,db,seenid,loaded){
      if(id=="sem_limits"){for(i=1;i<=nr;i++)if(row[i]~/^kernel.sem = [[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+/){split(row[i],a,/[[:space:]]+/);emit("sem_limits",a[3] "/" a[4] "/" a[5] "/" a[6])}}
      if(id=="sem_usage"){for(i=1;i<=nr;i++)if(row[i]~/^used arrays = [0-9]+$/){split(row[i],a," ");emit("sem_arrays",a[4])}else if(row[i]~/^allocated semaphores = [0-9]+$/){split(row[i],a," ");emit("sem_allocated",a[4])}}
      if(id=="apache_state_httpd"||id=="apache_state_apache2"){
        seenid=id;sub(/^apache_state_/,"",seenid);loaded=0
        for(i=1;i<=nr;i++)if(row[i]=="LoadState=loaded")loaded=1
        if(loaded)for(i=1;i<=nr;i++)if(row[i]~/^(ActiveState|SubState|Result)=[a-z-]+$/)emit("service_" seenid ".service",row[i])
      }
      if(id=="db_status"||id=="db_limits"){
        for(i=1;i<=nr;i++){split(row[i],a,/[[:space:]]+/);if(a[1]~/^(Threads_connected|Threads_running|Max_used_connections|Innodb_row_lock_current_waits|Innodb_row_lock_waits|Innodb_row_lock_time|Slow_queries|max_connections|max_allowed_packet|Uptime)$/&&a[2]~/^[0-9]+$/)emit("db_" a[1],a[2])}
      }
      if(id=="db_waits_legacy"||id=="db_waits_modern"){if(nr==1&&row[1]~/^[0-9]+$/)emit(id,row[1])}
      if(id=="repeat_vmstat"){
        for(i=1;i<=nr;i++){x=row[i];sub(/^[[:space:]]+/,"",x);split(x,a,/[[:space:]]+/);if(a[1]!~/^[0-9]+$/||a[17]!~/^[0-9]+$/)continue;if(++rows==1)continue;busy+=a[13]+a[14];io+=a[16];steal+=a[17]}
        if(rows>1)printf "ADAPT_FACT repeat_cpu_samples=%d busy_avg=%.1f iowait_avg=%.1f steal_avg=%.1f\n",rows-1,busy/(rows-1),io/(rows-1),steal/(rows-1)
      }
      if(id=="net_counters_before")procnet("before")
      if(id=="net_counters_after"&&wait_ok)procnet("after")
      if(id=="net_sample_wait")wait_ok=1
      if(id=="web_error_sample"||id=="web_journal"){
        for(i=1;i<=nr;i++){x=tolower(row[i]);if(x~/ah00023|ah01760|couldn.t create.*mutex/)mutex++;if(x~/max_children|server reached maxrequestworkers/)worker++;if(x~/too many connections|lock wait timeout|mysql server has gone away|sqlstate.*(2002|2006|1040)|error establishing a database connection/)db++}
        if(mutex){emit("web_sample_mutex",mutex);trigger("ipc","sampled mutex/startup error")}
        if(worker){emit("web_sample_worker_capacity",worker);trigger("resources","sampled worker saturation")}
        if(db){emit("web_sample_database_error",db);trigger("database","sampled DB error in web logs")}
      }
    }
    /^ADAPT_COMMAND id=/{clear();id=$2;sub(/^id=/,"",id);sub(/:$/,"",id);next}
    /^ADAPT_CHECK id=/{if(val("status")=="OK"&&val("id")==id)finish(id);clear();id="";next}
    /^ADAPT_DATA / && id!="" && nr<50 {row[++nr]=substr($0,12)}
  ' "$1"
}

audit_adaptive() {
  local plan="$1" module reason index=0 key entry
  local AUDIT_ADAPT_PRIMARY="${2:-}"
  local AUDIT_ADAPT_DEADLINE=$((SECONDS+AUDIT_ADAPT_BUDGET)) AUDIT_ADAPT_COUNT=0
  local modules=0
  local -a queue=() reasons=()
  local -A queued=()
  sep "INCIDENT — ADAPTIVE DIAGNOSTICS"
  echo "ADAPT_POLICY mode=$AUDIT_MODE budget=${AUDIT_ADAPT_BUDGET}s command_timeout=${AUDIT_ADAPT_TIMEOUT}s command_cap=$AUDIT_ADAPT_MAX_COMMANDS module_cap=$AUDIT_ADAPT_MAX_MODULES"
  if [ "$AUDIT_MODE" = quick ]; then echo "ADAPT_NOTE quick mode: adaptive phase not executed"; return 0; fi
  while IFS=$'\t' read -r module reason; do
    [[ "$module" =~ ^(ipc|web|database|resources|disk|network|history|ssh|tls|packages|docker)$ ]] || continue
    [ -z "${queued[$module]+x}" ] || continue
    queued[$module]=1; queue+=("$module"); reasons+=("$reason")
  done < "$plan"
  if [ "${#queue[@]}" = 0 ]; then echo "ADAPT_NOTE no rule triggered; not proof of health"; return 0; fi
  while ((index<${#queue[@]})); do
    module=${queue[index]}; reason=${reasons[index]}; ((index+=1))
    printf 'ADAPT_PLAN module=%s reason=%s\n' "$module" "$reason"
    if ((modules>=AUDIT_ADAPT_MAX_MODULES || SECONDS>=AUDIT_ADAPT_DEADLINE || AUDIT_ADAPT_COUNT>=AUDIT_ADAPT_MAX_COMMANDS)); then
      printf 'ADAPT_MODULE module=%s status=SKIPPED reason=budget\n' "$module"; continue
    fi
    ((modules+=1))
    printf 'ADAPT_MODULE module=%s status=START\n' "$module"
    audit_adapt_module "$module" > "$AUDIT_TMP/adapt-module" 2>&1
    cat "$AUDIT_TMP/adapt-module"
    audit_adapt_facts "$AUDIT_TMP/adapt-module" > "$AUDIT_TMP/adapt-facts"
    cat "$AUDIT_TMP/adapt-facts"
    while IFS= read -r entry; do
      if [[ "$entry" =~ ^ADAPT_TRIGGER[[:space:]]module=(ipc|web|database|resources|disk|network|history|ssh|tls|packages|docker)[[:space:]]reason= ]]; then
        key="${BASH_REMATCH[1]}"
        [ -z "${queued[$key]+x}" ] || continue
        queued[$key]=1; queue+=("$key"); reasons+=("follow-up from $module: ${entry#*reason=}")
      fi
    done < "$AUDIT_TMP/adapt-facts"
    rm -f -- "$AUDIT_TMP/adapt-module" "$AUDIT_TMP/adapt-facts"
    printf 'ADAPT_MODULE module=%s status=END (inspect individual checks)\n' "$module"
  done
  printf 'ADAPT_TOTAL modules_started=%s commands_started=%s\n' "$modules" "$AUDIT_ADAPT_COUNT"
}


# AI-first permission evidence: use primary HTTP/log observations, then collect
# bounded live metadata. No changes, no recursive traversal, no application code.
audit_fs_cmd() {
  local remain=$((fs_deadline-SECONDS)) limit
  if ((remain<=0)); then echo 'budget exhausted'; return 125; fi
  limit=$((remain<8?remain:8))
  timeout -k 1s "${limit}s" "$@" </dev/null 2>&1
}

audit_fs_evidence() {
  local primary="$1" fs_deadline=$((SECONDS+75))
  local d source root signal priority checked=0 skipped=0 uid comm account u out rc mode p
  local selinux=unknown
  local -a parents=() identities=()
  local -A seen=() users=()
  sep "INCIDENT — FILESYSTEM ACCESS EVIDENCE"
  echo "FS_POLICY budget=75s root_cap=12 worker_identity_cap=4 scope=read-only; configured roots are on-disk candidates; account tests do not reproduce service namespaces or SELinux domains"
  # Associate explicit domain 403s and sampled error-log permissions with
  # APP_ROOT. Do not treat 000 alone, a missing .htaccess, or a log hit alone
  # as proof of a permission fault. Target first, correlated symptoms second.
  local candidates
  candidates=$(awk -v target="$AUDIT_DOMAIN" '
    /^## /{sec=$0;next}
    sec~/WEB STACK/ && /^APP_ROOT / {
      d=$2; s=$3;sub(/^source=/,"",s);p=$0;sub(/^.* path=/,"",p)
      roots[d]=p;sources[d]=s
    }
    sec~/WEB STACK/ && /^(FRONT|BACKEND|PUBLIC) https?:\/\// && /=> .*HTTP 403( |$)/ {
      d=$2;sub(/^https?:\/\//,"",d);sub(/\/.*$/,"",d);deny[d]=1
    }
    sec~/WEB STACK/ && /^SITE RESULT / && /=(403)([\/ ]|$)/ {deny[$3]=1}
    sec~/WEB \/ PHP \/ DB ERROR/ && /^APP_LOG / {
      f=$2;sub(/^.*\//,"",f)
      if($0~/permission_signals=[1-9][0-9]*( |$)/){
        sub(/(\.error\.log|-error_log|\.error_log)$/,"",f);perm_log[f]=1
      }
    }
    END{
      for(d in roots){
        if(!deny[d]&&!perm_log[d])continue
        reason=(deny[d]&&perm_log[d]?"http403+permission_log":(deny[d]?"http403":"permission_log"))
        printf "%d\t%s\t%s\t%s\t%s\n",(d==target?0:(deny[d]&&perm_log[d]?1:2)),d,sources[d],roots[d],reason
      }
    }' "$primary" | sort -t $'\t' -k1,1n -k2,2)
  rc=$?
  if [ "$rc" != 0 ]; then printf 'FS_COVERAGE status=error reason=candidate_parser exit=%s\n' "$rc"; return "$rc"; fi
  if [ -z "$candidates" ]; then echo "FS_COVERAGE checked=0 skipped=0 reason=no_matching_http_or_log_signal"; return 0; fi
  if has getenforce; then
    selinux=$(audit_fs_cmd getenforce); rc=$?
    [ "$rc" = 0 ] || selinux=unknown
  fi
  printf 'FS_ENV selinux=%s uid=%s\n' "$selinux" "$(id -u)"
  # Identify actual non-root worker accounts, not assumed distro defaults.
  # Numeric EUID prevents truncated usernames; group sets may differ from
  # the live worker, so these are account-level checks only.
  out=$(audit_fs_cmd ps -eo euid=,comm=); rc=$?
  if [ "$rc" = 0 ]; then
    while read -r uid comm; do
      [[ "$uid" =~ ^[0-9]+$ && "$uid" != 0 && "$comm" =~ ^(nginx|apache2|httpd|httpd\.worker|lshttpd|litespeed|openlitespeed)$ ]] || continue
      printf 'FS_WORKER uid=%s process=%s\n' "$uid" "$comm"
      [ -z "${users[$uid]+x}" ] || continue
      users[$uid]=1
      if ((${#identities[@]}<4)); then identities+=("$uid"); fi
    done < <(printf '%s\n' "$out" | sort -u)
  else echo "FS_WORKER status=unavailable"; fi
  printf 'FS_WORKER_COVERAGE discovered=%s selected=%s\n' "${#users[@]}" ${#identities[@]}
  while IFS=$'\t' read -r priority d source root signal; do
    audit_domain_ok "$d" || continue
    printf 'FS_SITE domain=%s root_source=%s signal=%s path=%s\n' "$d" "$source" "$signal" "$root"
    if [[ "$root" != /* || "$root" = / || "$root" =~ [[:cntrl:]] ]]; then
      printf 'FS_SKIP domain=%s reason=unknown_or_unsafe_root\n' "$d"; ((skipped+=1)); continue
    fi
    if [ -n "${seen[$root]:-}" ]; then
      printf 'FS_SHARED domain=%s evidence_domain=%s\n' "$d" "${seen[$root]}"; continue
    fi
    if ((checked>=12 || SECONDS>=fs_deadline)); then
      printf 'FS_SKIP domain=%s reason=budget_or_root_cap\n' "$d"; ((skipped+=1)); continue
    fi
    seen[$root]="$d"; ((checked+=1))
    out=$(audit_fs_cmd stat -Lc 'mode=%a owner=%U group=%G uid=%u gid=%g type=%F ctime=%z' -- "$root"); rc=$?
    printf 'FS_ROOT domain=%s exit=%s %s\n' "$d" "$rc" "$out"
    if [ "$rc" = 0 ]; then
      mode="${out#mode=}"; mode="${mode%% *}"
      if [[ "$mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 0111)==0 )); then
        printf 'FS_FACT domain=%s root_has_no_execute_bits=yes mode=%s\n' "$d" "$mode"
      fi
    fi
    out=$(audit_fs_cmd stat -Lc 'mode=%a owner=%U group=%G type=%F' -- "$root/.htaccess"); rc=$?
    printf 'FS_HTACCESS domain=%s exit=%s %s\n' "$d" "$rc" "$out"
    if has namei; then
      out=$(audit_fs_cmd namei -l -- "$root/.htaccess"); rc=$?
      printf 'FS_CHECK domain=%s kind=path_chain exit=%s\n' "$d" "$rc"
      printf '%s\n' "$out" | awk -v d="$d" 'NR<=48{print "FS_PATH domain=" d " " $0} END{if(NR>48)print "FS_PATH domain=" d " truncated=yes"}'
    else printf 'FS_CHECK domain=%s kind=path_chain status=unavailable\n' "$d"; fi
    parents=(); p="$root"
    while [[ "$p" = /* && "$p" != / ]] && ((${#parents[@]}<24)); do
      parents+=("$p"); p="${p%/*}"; [ -n "$p" ] || p=/
    done
    if has getfacl; then
      out=$(audit_fs_cmd getfacl -p -- / "${parents[@]}"); rc=$?
      printf 'FS_CHECK domain=%s kind=directory_acl exit=%s chain_complete=%s\n' "$d" "$rc" "$([ "$p" = / ] && echo yes || echo no)"
      # Keep extended ACL and effective masks only; basic modes are in namei.
      printf '%s\n' "$out" | awk -v d="$d" '/^# file: /{f=$0;next} /^(user:[^:]+:|group:[^:]+:|mask:|default:)/{if(++n<=64)print "FS_ACL domain=" d " " f " " $0} END{if(n==0)print "FS_ACL domain=" d " extended_entries=none_in_output";if(n>64)print "FS_ACL domain=" d " truncated=yes"}'
      if [ "$rc" != 0 ]; then printf 'FS_ACL domain=%s detail=%s\n' "$d" "$(printf '%s\n' "$out" | tail -n 1)"; fi
      out=$(audit_fs_cmd getfacl -p -- "$root/.htaccess"); rc=$?
      printf 'FS_CHECK domain=%s kind=htaccess_acl exit=%s\n' "$d" "$rc"
      printf '%s\n' "$out" | awk -v d="$d" '/^(user:[^:]+:|group:[^:]+:|mask:|default:)/{if(++n<=24)print "FS_HTACCESS_ACL domain=" d " " $0} END{if(n>24)print "FS_HTACCESS_ACL domain=" d " truncated=yes"}'
    else printf 'FS_CHECK domain=%s kind=acl status=unavailable\n' "$d"; fi
    if [[ "$selinux" = Enforcing || "$selinux" = Permissive ]]; then
      out=$(audit_fs_cmd ls -Zd -- "${parents[@]}" "$root/.htaccess"); rc=$?
      printf 'FS_CHECK domain=%s kind=selinux_labels exit=%s\n' "$d" "$rc"
      printf '%s\n' "$out" | awk -v d="$d" 'NR<=26{print "FS_SELINUX domain=" d " " $0}'
    fi
    if [ "$(id -u)" != 0 ] || ! has runuser || ! has getent || ((${#identities[@]}==0)); then
      printf 'FS_ACCESS domain=%s status=not_checked reason=requires_root_runuser_and_worker_account\n' "$d"; continue
    fi
    for uid in "${identities[@]}"; do
      account=$(audit_fs_cmd getent passwd "$uid"); rc=$?
      u="${account%%:*}"
      if [ "$rc" != 0 ] || [[ ! "$u" =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*[$]?$ ]]; then
        printf 'FS_ACCESS domain=%s uid=%s status=account_unresolved\n' "$d" "$uid"; continue
      fi
      # Constant shell code; path passed as an argument, never interpreted.
      out=$(audit_fs_cmd runuser -u "$u" -- /bin/sh -c '
        d=$1
        if [ -x "$d" ]; then traverse=yes; else traverse=no; fi
        if [ -r "$d" ]; then list_read=yes; else list_read=no; fi
        if [ "$traverse" = no ]; then htaccess=unknown_due_to_traverse
        elif [ ! -e "$d/.htaccess" ] && [ ! -L "$d/.htaccess" ]; then htaccess=absent_or_not_visible
        elif [ -r "$d/.htaccess" ]; then htaccess=readable; else htaccess=not_readable; fi
        p=$d; blocked=
        while [ "$p" != / ] && [ -n "$p" ]; do
          if [ ! -x "$p" ]; then blocked=$p; fi
          p=${p%/*}; [ -n "$p" ] || p=/
        done
        printf "traverse=%s list_read=%s htaccess=%s first_blocked_path=%s\n" "$traverse" "$list_read" "$htaccess" "${blocked:-none}"
      ' sh "$root"); rc=$?
      printf 'FS_ACCESS domain=%s uid=%s user=%s exit=%s %s\n' "$d" "$uid" "$u" "$rc" "$out"
    done
  done <<< "$candidates"
  printf 'FS_COVERAGE checked=%s skipped=%s elapsed_budget_remaining=%s\n' "$checked" "$skipped" "$((fs_deadline-SECONDS))"
}


# Evidence summary is additive. Rules are conservative: historic log samples
# are not treated as fresh incidents, absence of evidence is not healthy.
audit_incident_summary() {
  LC_ALL=C awk -v mode="$AUDIT_MODE" -v rc="$2" '
    function val(key, i,a){for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]==key)return a[2]}return ""}
    function pct(x,a){split(x,a,"/");return a[2]>0?100*a[1]/a[2]:-1}
    function finding(id,sev,confidence,msg){n++;printf "DIAG_FINDING id=%s severity=%s confidence=%s: %s\n",id,sev,confidence,msg}
    function evidence(id,source,msg){printf "DIAG_EVIDENCE id=%s source=%s: %s\n",id,source,msg}
    function missing(id,msg){printf "DIAG_MISSING id=%s: %s\n",id,msg}
    /^## /{sec=$0;svc="";next}
    sec ~ /IPC \/ KERNEL/ && /^IPC_SEM /{arr=val("arrays");sems=val("semaphores");ipc=1}
    sec ~ /IPC \/ KERNEL/ && /^IPC_LOG / && val("mutex_signals")+0>0 {mutex+=val("mutex_signals")}
    sec ~ /IPC \/ KERNEL/ && /^IPC_OWNER_NAME / && val("owner")=="apache"{apache_owner=val("arrays")}
    sec ~ /SERVICES \/ AUTOSTART/ && /^--- [A-Za-z0-9@_.-]+\.service ---$/ {svc=$2;next}
    sec ~ /SERVICES \/ AUTOSTART/ && /^ActiveState=/ && svc~/^(httpd|apache2)\.service$/ {if($0=="ActiveState=active")apache_active=1;else if($0=="ActiveState=failed")apache_bad=1}
    sec ~ /SERVICES \/ AUTOSTART/ && /^SERVICE_FINDING /{services++;if($2~/^(httpd|apache2)\./)apache_bad=1}
    sec ~ /WEB STACK/ && /^FRONT https?:\/\// && /curl: \(52\)|curl\/timeout exit=52/ {empty_reply++}
    sec ~ /WEB STACK/ && /^BACKEND https?:\/\// && /=> .*HTTP 403( |$)/ {backend403++}
    sec ~ /FILESYSTEM ACCESS EVIDENCE/ && /^FS_SITE / {fs_signal[val("domain")]=val("signal")}
    sec ~ /FILESYSTEM ACCESS EVIDENCE/ && /^FS_FACT / && val("root_has_no_execute_bits")=="yes" {fs_n++;if(fs_n<=12)fs_rows[fs_n]=$0 " signal=" fs_signal[val("domain")]}
    sec ~ /FILESYSTEM ACCESS EVIDENCE/ && /^FS_ACCESS / && val("exit")=="0" && val("traverse")=="no" {fs_denied++;if(fs_denied<=12)fs_access[fs_denied]=$0}
    sec ~ /FILESYSTEM ACCESS EVIDENCE/ && /^FS_COVERAGE / {fs_coverage=$0}
    sec ~ /WEB STACK/ && /^SITE RESULT /{sites++;if($0~/=(5[0-9][0-9]|000|ORIGIN_UNKNOWN)([\/ ]|$)|FAILURE|TIMEOUT/||($0~/http=NO_LISTENER/&&$0~/https=NO_LISTENER/)) {badsite++;if(badsite<=5)site[badsite]=$0};if($0~/NOT_CHECKED/)site_skip++}
    sec ~ /WEB STACK/ && /=> NO MATCHING LISTENER|=> NO UNIX SOCKET|=> SOCKET EXISTS BUT NOT LISTENING/ {backends++}
    sec ~ /PACKAGE MANAGER/ && /^PACKAGE_STATE / {if($0~/status=(needs_review|error|busy)( |$)/){pkg++;if(pkg<=5)pk[pkg]=$0}else if($0~/status=unavailable/)pkg_skip++}
    sec ~ /PACKAGE MANAGER/ && /^PACKAGE_LOCK / {locks++}
    sec ~ /^## DOCKER$/ && /^DOCKER_STATE / {docker_state=$0;if($0~/status=(error|timeout)( |$)/)docker_bad=1}
    sec ~ /^## DOCKER$/ && /^DOCKER_PROBLEMS count=/ {docker_problems=val("count")+0}
    sec ~ /LIVE LOAD/ && /^LIVE_CGROUP / {cg=$0;if(val("cpu_quota_pct")+0>=80||val("mem_working_pct")+0>=85||val("pids_pct")+0>=80)cg_pressure=1;cg_oom=val("oom_kill_total")+0;cg_oom_delta=val("oom_kill_delta")+0}
    sec ~ /LIVE LOAD/ && /^LIVE_CPU / && val("samples")+0>0 {cpu=val("busy_avg")+0;io=val("iowait_avg")+0;steal=val("steal_avg")+0;blocked=val("blocked_avg")+0;cpu_seen=1;cpu_line=$0}
    sec ~ /LIVE LOAD/ && /total.*used.*free.*available/{mem_header=1}
    sec ~ /LIVE LOAD/ && /^Mem:/ && mem_header && NF>=7 && $2>0 && $NF~/^[0-9]+$/ {mem_seen=1;mem_pct=100*$NF/$2;mem_line=$0}
    sec ~ /LIVE LOAD/ && /^DB_ACTIVITY db=/ && $0!~/command=Sleep / && tolower($0)~/state=.*(lock|waiting for)/ {dbwait++;if(dbwait<=3)db[dbwait]=$0}
    sec ~ /LIVE LOAD/ && /^DB_LOCK_CURRENT [0-9]+$/ {db_primary=$2}
    sec ~ /STORAGE \/ MEMORY|DISK \/ INODES/ && /^\[!\] (filesystem|inode usage)/ {disk++;if($0~/inode usage/)inode++;else blocks++;if(disk<=8)dl[disk]=$0}
    sec ~ /IPC \/ KERNEL/ && /^KERNEL_FINDING / {kernel++;if(kernel<=3)kl[kernel]=$0}
    sec ~ /CONTROL PANEL/ && /^PANEL / && $0~/\[TIMEOUT\]|\[CONNECT FAILURE\]|\[TLS FAILURE\]|HTTP 5[0-9][0-9]/ {if($0~/ TLS_VERIFY /&&$0~/\[TLS FAILURE\]/)panel_tls++;else panel++}
    sec ~ /WEB \/ PHP \/ DB ERROR/ && /^APP_ERROR / && val("category")~/^(database_global_packet_denied|database_privilege|database_auth|database_missing_table|database_connection|database_query|database_corruption)$/ {app_db++;if(app_db<=8)app_db_rows[app_db]="domain=" val("domain") " category=" val("category") " sampled_lines=" val("count");if(val("category")=="database_global_packet_denied")app_packet++}
    sec ~ /WEB STACK/ && /^APP_FINDING / && /WordPress REST pretty path=/ {rest++;if(rest<=5)rest_rows[rest]=$0}
    sec ~ /WEB STACK/ && /^APP_SUMMARY / {app_cap=val("cap")+0}
    sec ~ /WEB STACK/ && /^APP_ROUTE / && /NOT CHECKED/ {app_route_missing++}
    sec ~ /WEB \/ PHP \/ DB ERROR/ && /^APP_DB_PACKET / && val("requested_max_bytes")~/^[0-9]+$/ {if(val("requested_max_bytes")+0>packet_requested)packet_requested=val("requested_max_bytes")+0}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT db_max_allowed_packet=[0-9]+$/ {packet_current=val("db_max_allowed_packet")}
    sec ~ /BOOT HISTORY/ && /Out of memory: Killed process|oom-kill/ {oom++}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_MODULE / {if(val("status")=="START")started++;else if(val("status")=="END")ended++;else if(val("status")=="SKIPPED")mskip++}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_CHECK / {st=val("status");if(st=="OK")ok++;else if(st=="SKIPPED")skip++;else if(st=="ERROR"||st=="TIMEOUT")err++}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT sem_arrays=[0-9]+$/ {sem_now=val("sem_arrays")}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT sem_allocated=[0-9]+$/ {sem_alloc_now=val("sem_allocated")}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT sem_limits=/ {split(val("sem_limits"),sl,"/");sem_limit_now=sl[4];sem_total_limit_now=sl[2]}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT service_(httpd|apache2)\.service=ActiveState=active$/ {apache_now_active=1}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT db_Innodb_row_lock_current_waits=[0-9]+$/ {db_now=val("db_Innodb_row_lock_current_waits")}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT db_waits_(legacy|modern)=[0-9]+$/ {split($2,a,"=");if(a[2]+0>lock_rows)lock_rows=a[2]+0;lock_seen=1}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT repeat_cpu_samples=/ {repeat_cpu=$0}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT web_sample_worker_capacity=[0-9]+$/ {worker_samples+=val("web_sample_worker_capacity")}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT web_sample_database_error=[0-9]+$/ {db_error_samples+=val("web_sample_database_error")}
    sec ~ /ADAPTIVE DIAGNOSTICS/ && /^ADAPT_FACT net_delta_/ {split($2,a,"=");if(a[2]+0>0&&a[1]!~/OutSegs$/){net_count++;if(net_count<=5)net[net_count]=$2}}
    END {
      print "===================================================="
      print "## INCIDENT SUMMARY / EVIDENCE AND COVERAGE"
      print "===================================================="
      print "DIAG_POLICY mode=" mode " hypotheses are rule-based; source data follow; no automatic repairs"
      if(ipc && (pct(arr)>=75||pct(sems)>=75)){
        finding("ipc_capacity",(pct(arr)>=90||pct(sems)>=90)?"CRITICAL":"WARNING","observed","Semaphore capacity pressure in current namespace")
        evidence("ipc_capacity","IPC","arrays=" arr " semaphores=" sems)
        if(apache_owner!="")evidence("ipc_capacity","IPC","Apache-owned arrays=" apache_owner)
        if(sem_now!=""&&sem_limit_now>0)evidence("ipc_capacity","ADAPTIVE","repeat arrays=" sem_now "/" sem_limit_now)
        if(apache_bad&&!apache_active&&!apache_now_active&&mutex&&(pct(arr)>=90||pct(sems)>=90)){
          if(sem_now!=""&&sem_alloc_now!=""&&sem_limit_now>0&&sem_total_limit_now>0&&100*sem_now/sem_limit_now<75&&100*sem_alloc_now/sem_total_limit_now<75){finding("apache_ipc_changed","WARNING","hypothesis","Primary IPC array pressure no longer present in repeat sample; state changed during audit")}
          else {
          finding("apache_ipc","CRITICAL","high-hypothesis","Apache startup failure consistent with IPC exhaustion")
          evidence("apache_ipc","SERVICES","Apache failed or restarting")
          evidence("apache_ipc","IPC","high capacity plus sampled mutex signals=" mutex)
          if(backends)evidence("apache_ipc","WEB","missing upstream listeners observed; association with Apache must be checked")
          missing("apache_ipc","Verify current ownership and service-specific errors; do not remove IPC solely from this report")
          }
        }else if(apache_active||apache_now_active)evidence("ipc_capacity","SERVICES","Apache active in at least one snapshot; do not infer a persistent Apache outage")
        else missing("ipc_capacity","Current service-specific startup error and ownership needed to attribute failure")
      }
      if(pkg||locks){finding("package_manager","WARNING","observed","Package state needs review or a lock was observed; not proof of a failed installer");for(i=1;i<=pkg&&i<=5;i++)evidence("package_manager","PACKAGE",pk[i]);if(locks)evidence("package_manager","PACKAGE","lock rows=" locks " (may be normal package activity)");missing("package_manager","Check exact installer command, current repository access and package transaction logs")}
      if(docker_bad||docker_problems){finding("docker_health","WARNING","observed","Local Docker API or reported container state requires attention");if(docker_state!="")evidence("docker_health","DOCKER",docker_state);if(docker_problems)evidence("docker_health","DOCKER","restarting/unhealthy containers=" docker_problems);missing("docker_health","Registry access and successful container creation not tested")}
      if(pkg_skip)print "DIAG_MISSING packages: package check unavailable or timed out"
      if(docker_state~/status=unavailable/)print "DIAG_MISSING docker: standard local daemon socket unavailable; rootless/custom endpoint not checked"
      if(fs_n||fs_denied){
        finding("filesystem_access","HIGH","observed","Live document-root mode or worker-account traversal evidence; correlate with domain HTTP status and logs")
        for(i=1;i<=fs_n&&i<=12;i++)evidence("filesystem_access","FS",fs_rows[i])
        for(i=1;i<=fs_denied&&i<=12;i++)evidence("filesystem_access","FS",fs_access[i])
      }
      if(fs_coverage!="")evidence("filesystem_access","FS",fs_coverage)
      if(empty_reply||backend403)printf "DIAG_EVIDENCE id=web_response_layers source=WEB: frontend_empty_reply_probes=%d backend_http403_probes=%d (different layers; local empty reply is not proof of public outage or return 444)\n",empty_reply+0,backend403+0
      if(services){finding("service_state","HIGH","observed","Service failure/restart loop detected");evidence("service_state","SERVICES","findings=" services)}
      if(backends||badsite){finding("web_health","HIGH","observed","Site/upstream checks require attention; root cause not established");evidence("web_health","WEB","bad site rows=" badsite+0 " missing upstream rows=" backends+0);for(i=1;i<=badsite&&i<=5;i++)evidence("web_health","WEB",site[i]);missing("web_health","Check vhost mapping, backend response, and current application errors")}
      if(cpu_seen&&(cpu>=80||io>=15||steal>=10||blocked>=1)){finding("runtime_pressure","WARNING","observed","Short CPU/IO sample exceeds heuristic threshold");evidence("runtime_pressure","LIVE",cpu_line);missing("runtime_pressure","Compare repeated samples, process metrics and historical workload")}
      if(cg_oom){finding("cgroup_oom",cg_oom_delta>0?"CRITICAL":"WARNING",cg_oom_delta>0?"observed":"historical","OOM kills recorded in visible cgroup; lifetime counter is not incident timestamp");evidence("cgroup_oom","LIVE",cg);missing("cgroup_oom","Identify killed process and timing; no automatic SWAP changes")}
      if(cg_pressure){finding("cgroup_pressure","WARNING","observed","Visible cgroup CPU quota, memory working set or PID utilization exceeds threshold");evidence("cgroup_pressure","LIVE",cg);missing("cgroup_pressure","Compare repeated samples and ancestor limits; host totals alone do not describe VPS limits")}
      if(mem_seen&&mem_pct<10){finding("memory_pressure","WARNING","observed","Available memory below 10 percent in primary sample");evidence("memory_pressure","LIVE",mem_line);missing("memory_pressure","Compare memory pressure over time and cgroup/service limits; no automatic SWAP changes")}
      if(dbwait||db_primary+0>0||db_now+0>0||lock_rows>0){finding("database_waits","WARNING","hypothesis","Database wait states/lock rows observed; not proof of cause of site failure");for(i=1;i<=dbwait&&i<=3;i++)evidence("database_waits","LIVE",db[i]);if(db_primary!="")evidence("database_waits","LIVE","current InnoDB row lock waits=" db_primary);if(db_now!="")evidence("database_waits","ADAPTIVE","current InnoDB row lock waits=" db_now);if(lock_seen)evidence("database_waits","ADAPTIVE","lock wait table rows=" lock_rows+0);missing("database_waits","Correlate current lock counts with affected application and timing")}
      if(worker_samples){finding("web_worker_capacity","WARNING","historical","Worker-capacity signals in bounded web logs");evidence("web_worker_capacity","ADAPTIVE","sampled lines=" worker_samples);missing("web_worker_capacity","Current pool/worker counts and timestamps needed to attribute outage")}
      if((badsite||backends)&&(dbwait||db_primary+0>0||db_now+0>0||lock_rows>0))print "DIAG_LINK web_health -> database_waits: co-observed; dependency and event timing must be established before attributing the site failure"
      if(db_error_samples)print "DIAG_EVIDENCE id=database_waits source=ADAPTIVE: sampled web DB error lines=" db_error_samples " (may be historical)"
      if(repeat_cpu!="")evidence("runtime_sample","ADAPTIVE",repeat_cpu)
      if(net_count){finding("network_counters","INFO","observed","Kernel TCP/IP error or retransmit counters increased during short sample");for(i=1;i<=net_count&&i<=5;i++)evidence("network_counters","ADAPTIVE",net[i]);missing("network_counters","Compare rates, interface counters and external endpoint measurements before attributing packet loss")}
      if(disk){finding("storage_pressure","HIGH","observed","Filesystem or inode pressure");evidence("storage_pressure","STORAGE","block warnings=" blocks+0 " inode warnings=" inode+0);for(i=1;i<=disk&&i<=8;i++)evidence("storage_pressure","STORAGE",dl[i])}
      if(kernel){finding("kernel_limits","HIGH","observed","Kernel capacity warning");for(i=1;i<=kernel&&i<=3;i++)evidence("kernel_limits","IPC",kl[i])}
      if(panel){finding("panel_response","WARNING","observed","Panel HTTP/TLS transport or server error");evidence("panel_response","PANEL","affected probe rows=" panel);missing("panel_response","Verify local response and configured panel hostname")}
      if(panel_tls){finding("panel_tls_verification","WARNING","observed","Panel certificate verification failed; not proof of panel outage");evidence("panel_tls_verification","PANEL","affected verification rows=" panel_tls);missing("panel_tls_verification","Check certificate trust and configured hostname; compare local HTTP response")}
      if(app_db){finding("application_database_errors","WARNING","historical","Database errors in bounded application/database log samples");for(i=1;i<=app_db&&i<=8;i++)evidence("application_database_errors","APP_LOG",app_db_rows[i]);missing("application_database_errors","Verify timestamps, current DB state and affected operation; not proof of current outage")}
      if(app_packet||packet_requested){
        finding("database_global_packet_denied","WARNING","historical","Application attempted a privileged global max_allowed_packet change")
        if(app_packet)evidence("database_global_packet_denied","APP_LOG","affected source rows=" app_packet)
        if(packet_requested>0)evidence("database_global_packet_denied","APP_LOG",sprintf("sampled requested maximum bytes=%.0f",packet_requested))
        if(packet_current!=""){
          evidence("database_global_packet_denied","ADAPTIVE","current global max_allowed_packet bytes=" packet_current)
          if(packet_requested>0)evidence("database_global_packet_denied","COMPARISON",(packet_current+0<packet_requested?"current limit below sampled requested maximum":"current limit meets or exceeds sampled requested maximum"))
        }
        missing("database_global_packet_denied","Verify application requirements and restore outcome; do not grant SUPER or change global settings automatically")
      }
      if(rest){finding("wordpress_rest_routing","WARNING","observed","WordPress REST path and query endpoint responses differ");for(i=1;i<=rest&&i<=5;i++)evidence("wordpress_rest_routing","WEB",rest_rows[i]);missing("wordpress_rest_routing","Inspect routing, cache and intentional access restrictions; HTTP content type is not full functional verification")}
      if(oom){finding("historical_oom","WARNING","historical","OOM-related lines in retained boot logs");evidence("historical_oom","BOOT","matching lines=" oom " (not unique events)")}
      if(!n)print "DIAG_NOTE No configured rule matched available evidence; not a clean bill of health."
      printf "DIAG_COVERAGE primary_exit=%s ipc_sample=%s cpu_sample=%s sites=%d sites_not_checked=%d app_routes_skipped_by_cap=%d app_route_probes_not_checked=%d adaptive_started=%d adaptive_ended=%d adaptive_modules_skipped=%d checks_ok=%d checks_skipped=%d checks_error_or_timeout=%d\n",rc,ipc?"yes":"no",cpu_seen?"yes":"no",sites,site_skip,app_cap,app_route_missing,started,ended,mskip,ok,skip,err
      if(rc!=0||skip||err||mskip||site_skip||app_cap||app_route_missing||started!=ended||!ipc||!cpu_seen||mode=="quick")print "DIAG_MISSING coverage: incomplete or intentionally limited checks; see individual statuses and full report."
      print "DIAG_NOTE Summary is not a substitute for source logs, live verification or administrator judgement."
      print "===================================================="
    }' "$1"
}

audit_quick_primary() {
  audit_runtime_pressure
  audit_ipc_pressure
  sep "INCIDENT — SERVICES / AUTOSTART / RESTART HISTORY"
  if audit_systemd; then
    audit_exec systemctl --failed --no-pager
    local u state
    for u in nginx httpd apache2 mariadb mysql sshd ssh; do
      state=$(audit_cmd systemctl show "$u.service" -p LoadState -p ActiveState -p SubState -p Result 2>/dev/null)
      [[ "$state" == *LoadState=loaded* ]] || continue
      echo "--- $u.service ---"; printf '%s\n' "$state"
      if [[ "$state" == *SubState=auto-restart* || "$state" == *ActiveState=failed* ]]; then echo "SERVICE_FINDING $u.service failure or restart loop"; fi
    done
  fi
  sep "INCIDENT — STORAGE / MEMORY PRESSURE"
  audit_df_warnings blocks
  audit_df_warnings inode
  audit_exec df -h /
  sep "NETWORK — LOCAL PORTS / FIREWALL"
  audit_exec ss -lntp
  echo "Quick mode: full inventory, HTTP, network-active, detailed logs and adaptive diagnostics omitted."
}

main_audit() {
audit_detect
echo "SERVER AUDIT REPORT v4.1.0-test"
echo "Bash: $BASH_VERSION (mode=$AUDIT_BASH_MODE)"
echo "HTTP client pinning: $AUDIT_CURL_MODE"
echo "History: last $AUDIT_HISTORY_DAYS days, current and previous retained boot; target: ${AUDIT_DOMAIN:-auto}; path: ${AUDIT_PATH:-auto}"
echo "Host: $(hostname)   Date: $(date -u +'%Y-%m-%d %H:%M:%S UTC')"
echo "===================================================="

# ---------- 0. СВОДКА: ЧТО НАЙДЕНО НА СЕРВЕРЕ ----------
if [ "$AUDIT_MODE" = quick ]; then audit_quick_primary; return 0; fi
sep "СВОДКА — что установлено (без подробностей, см. разделы ниже)"
yn() { [ "$2" = "1" ] && echo "  [x] $1" || echo "  [ ] $1"; }
has_dir_or_cmd() { [ -d "$1" ] && return 0; [ -n "${2:-}" ] && has "$2"; }

echo "Панели управления:"
yn "HestiaCP"    "$([ -d /usr/local/hestia ] && echo 1 || echo 0)"
yn "ISPmanager"  "$([ -d /usr/local/mgr5 ] && echo 1 || echo 0)"
yn "FastPanel"   "$([ -d /usr/local/fastpanel2 ] && echo 1 || echo 0)"
yn "DirectAdmin" "$([ -d /usr/local/directadmin ] && echo 1 || echo 0)"
yn "aaPanel"     "$([ -d /www/server/panel ] && echo 1 || echo 0)"
yn "VestaCP"     "$([ -d /usr/local/vesta ] && echo 1 || echo 0)"
yn "Plesk"       "$([ -d /usr/local/psa ] && echo 1 || echo 0)"
yn "cPanel/WHM"  "$([ -d /usr/local/cpanel ] && echo 1 || echo 0)"
yn "CyberPanel"  "$([ -d /usr/local/CyberCP ] && echo 1 || echo 0)"
yn "CloudPanel"  "$( ( [ -d /home/clp ] || [ -d /etc/cloudpanel ] || has clpctl ) && echo 1 || echo 0)"
yn "Webmin/Virtualmin" "$([ -d /etc/webmin ] && echo 1 || echo 0)"
yn "KeyHelp" "$([ -d /home/keyhelp ] && echo 1 || echo 0)"
echo "Веб-серверы / рантаймы:"
yn "nginx"    "$([ -n "$NGINX_BIN" ] && echo 1 || echo 0)"
yn "apache"   "$([ -n "$APACHE_BIN" ] && echo 1 || echo 0)"
yn "OpenLiteSpeed" "$([ -n "$OLS_BIN" ] || [ -d /usr/local/lsws/conf ] && echo 1 || echo 0)"
yn "PHP"      "$( (has php || [ -d /www/server/php ] || [ -d /etc/php ] || [ -d /etc/php-fpm.d ]) && echo 1 || echo 0)"
yn "PM2 (Node.js)" "$(has pm2 && echo 1 || echo 0)"
echo "Базы данных:"
yn "MySQL/MariaDB" "$([ -n "$MYSQLADMIN_BIN" ] || [ -d /www/server/mysql ] && echo 1 || echo 0)"
yn "PostgreSQL"    "$(has psql && echo 1 || echo 0)"
yn "Redis"         "$(has redis-cli && echo 1 || echo 0)"
yn "MongoDB"       "$(has mongod && echo 1 || echo 0)"
echo "Инфраструктура:"
yn "Docker"      "$(has docker && echo 1 || echo 0)"
yn "WireGuard"   "$(has wg && echo 1 || echo 0)"
yn "certbot (SSL)" "$(has certbot && echo 1 || echo 0)"
yn "fail2ban"    "$(has fail2ban-client && echo 1 || echo 0)"
yn "ufw"         "$(has ufw && echo 1 || echo 0)"
yn "firewalld"   "$(has firewall-cmd && echo 1 || echo 0)"
echo "Подробности по каждому пункту — в соответствующих разделах ниже."

# High-priority incident evidence first: it must survive report truncation.
audit_runtime_pressure
audit_ipc_pressure
audit_boot_history
audit_service_inventory
audit_package_health
audit_firewall_health
audit_bot_traffic
audit_panel_health
audit_web
audit_logs
audit_tuning
audit_history_evidence
audit_disk_pressure

# ---------- 1. ОС / АРХИТЕКТУРА / ВРЕМЯ РАБОТЫ ----------
sep "OS / UPTIME"
run "cat /etc/os-release | grep -E '^(PRETTY_NAME|ID|ID_LIKE|VERSION)='"
run "uname -a"
run "uptime"
run "who -r"
INIT_SYSTEM="unknown"
if audit_systemd; then
  INIT_SYSTEM="systemd"
elif has rc-status; then
  INIT_SYSTEM="OpenRC"
elif has service; then
  INIT_SYSTEM="SysV (service)"
fi
echo "Init-система: $INIT_SYSTEM"

echo "--- Синхронизация времени ---"
if has timedatectl; then
  run "timedatectl status 2>&1 | grep -iE 'local time|time zone|ntp|synchroni'"
elif has chronyc; then
  run "chronyc tracking 2>&1 | head -n 10"
elif has ntpq; then
  run "ntpq -p 2>&1 | head -n 10"
else
  echo "Нет timedatectl/chronyc/ntpq — проверить синхронизацию времени не удалось."
fi

echo "--- Требуется ли перезагрузка ---"
if [ -f /var/run/reboot-required ]; then
  echo "[!] ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА (обновлялось ядро/системные библиотеки)"
  [ -f /var/run/reboot-required.pkgs ] && { echo "Пакеты:"; cat /var/run/reboot-required.pkgs; }
elif has needs-restarting; then
  if needs-restarting -r >/dev/null 2>&1; then
    echo "Перезагрузка не требуется (needs-restarting -r)"
  else
    echo "[!] ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА (needs-restarting -r)"
  fi
else
  echo "Не удалось определить (нет /var/run/reboot-required и needs-restarting) — актуально для Debian/Ubuntu и RHEL/CentOS с yum-utils/dnf-utils соответственно."
fi

echo "--- Обновления пакетов ---"
if has apt; then
  UPD_COUNT=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
  echo "apt: доступно обновлений (включая security): $UPD_COUNT"
elif has dnf; then
  UPD_COUNT=$(audit_cmd dnf -C check-update -q 2>/dev/null | grep -cE '^[^ ]+\.' || true)
  echo "dnf: доступно обновлений (локальный кеш, может быть неполным): $UPD_COUNT"
elif has yum; then
  UPD_COUNT=$(audit_cmd yum -C check-update -q 2>/dev/null | grep -cE '^[^ ]+\.' || true)
  echo "yum: доступно обновлений (локальный кеш, может быть неполным): $UPD_COUNT"
elif has apk; then
  run "apk version -l '<' 2>/dev/null | head -n 20"
else
  echo "Не найден apt/dnf/yum/apk — пропущено."
fi

# ---------- 2. CPU / ПАМЯТЬ / SWAP / НАГРУЗКА ----------
sep "CPU / MEMORY / SWAP / LOAD"
run "nproc"
run "cat /proc/loadavg"

echo "--- Лимит открытых файлов (ulimit -n) ---"
ULIMIT_N=$(ulimit -n 2>/dev/null || echo "?")
echo "Текущий процесс: $ULIMIT_N"
if [ "$ULIMIT_N" != "?" ] && [ "$ULIMIT_N" != "unlimited" ] && [ "$ULIMIT_N" -lt 4096 ] 2>/dev/null; then
  echo "[!] ВНИМАНИЕ: лимит открытых файлов низкий (< 4096) — частая причина"
  echo "    ошибок вида 'too many open files' у nginx/докер-контейнеров под нагрузкой."
fi

run "free -h"

echo "--- Memory usage summary ---"
read -r MTOTAL MUSED MFREE MSHARED MBUFF MAVAIL <<EOF
$(free -m | awk '/^Mem:/ {print $2, $3, $4, $5, $6, $7}')
EOF
if [ -n "${MTOTAL:-}" ] && [ "$MTOTAL" -gt 0 ]; then
  MUSED_PCT=$((MUSED * 100 / MTOTAL))
  echo "RAM: занято ${MUSED_PCT}% (${MUSED} MiB из ${MTOTAL} MiB), свободно ${MFREE} MiB, доступно (available) ${MAVAIL:-?} MiB"
  [ "$MUSED_PCT" -ge 90 ] && echo "[!] ВНИМАНИЕ: занято >= 90% RAM"
fi
read -r STOTAL SUSED SFREE <<EOF
$(free -m | awk '/^Swap:/ {print $2, $3, $4}')
EOF
if [ -n "${STOTAL:-}" ] && [ "$STOTAL" -gt 0 ]; then
  SUSED_PCT=$((SUSED * 100 / STOTAL))
  echo "Swap: занято ${SUSED_PCT}% (${SUSED} MiB из ${STOTAL} MiB)"
  [ "$SUSED_PCT" -ge 50 ] && echo "[!] ВНИМАНИЕ: активно используется swap (>= 50%) — возможна нехватка RAM"
else
  echo "Swap: не настроен (0 MiB)"
fi
echo

run "vmstat 1 3"
if has mpstat; then
  echo "--- mpstat (per-CPU utilization, 2 samples) ---"
  mpstat 1 2 2>&1
  echo
fi
if has iostat; then
  echo "--- iostat (disk I/O, 2 samples) ---"
  iostat -xz 1 2 2>&1
  echo
else
  echo "(iostat не установлен — пакет sysstat даст более подробную картину диска/CPU)"
fi
echo "--- Top-10 by RAM ---"
ps -eo pid,ppid,user,comm,%mem,rss,%cpu,etimes --sort=-rss | head -n 16
echo
echo "--- Top-10 by CPU ---"
ps -eo pid,ppid,user,comm,%mem,rss,%cpu,etimes --sort=-%cpu | head -n 16
echo

# ---------- 3. ДИСК / INODE / LVM ----------
sep "DISK / INODES"
run "df -lhT"

echo "--- Занятость диска (предупреждение при >= 90%) ---"
audit_cmd df -l -P 2>/dev/null | awk 'NR>1 && $1 !~ /^(tmpfs|devtmpfs|overlay|shm)$/ {
  pct = $5; sub(/%/, "", pct);
  printf "%-6s%% %-20s %s\n", pct, $6, $1
  if (pct+0 >= 90) print "[!] ВНИМАНИЕ: " $6 " занято на " pct "% (" $1 ")"
}'
echo

run "df -li"
if has lvs; then run "lvs"; run "vgs"; run "pvs"; fi
if has lsblk; then run "lsblk -f"; fi

# ---------- 7. СЕТЬ ----------
sep "NETWORK — INTERFACES / ROUTES / DNS"
run "ip -brief addr"
run "ip route"
run "ip -6 route"
run "ip -6 neigh"
run "cat /etc/resolv.conf"

if [ "${SKIP_NET:-0}" != "1" ]; then
  sep "NETWORK — CONNECTIVITY (ping/DNS/latency)"
  echo "--- Ping (4 packets each) ---"
  for target in "8.8.8.8:Google DNS" "1.1.1.1:Cloudflare DNS" "ya.ru:Yandex" "google.com:Google.com"; do
    ip="${target%%:*}"; label="${target##*:}"
    echo "    ping $label..." >&3
    echo ">> $label ($ip)"
    ping -c 4 -W 2 "$ip" 2>&1 | tail -n 6
    echo
  done

  echo "--- DNS resolution check ---"
  for domain in google.com ya.ru cloudflare.com; do
    if has dig; then
      echo ">> $domain:"; audit_cmd dig +time=2 +tries=1 +short "$domain" | head -n 3
    elif has host; then
      echo ">> $domain:"; audit_cmd host "$domain" | head -n 3
    else
      echo ">> $domain:"; audit_cmd getent hosts "$domain"
    fi
  done
  echo

  echo "    traceroute..." >&3
  echo "--- Traceroute to 8.8.8.8 (first 10 hops) ---"
  if has traceroute; then
    audit_cmd traceroute -m 10 -w 2 8.8.8.8 2>&1
  elif has tracepath; then
    audit_cmd tracepath -m 10 8.8.8.8 2>&1
  else
    echo "traceroute/tracepath не установлены"
  fi
  echo

  echo "--- HTTPS outbound check (curl) ---"
  if has curl; then
    for url in "https://www.google.com" "https://api.telegram.org" "https://github.com"; do
      code=$(curl -q -o /dev/null -s -w "%{http_code} (%{time_total}s)" --max-time 5 "$url")
      echo "$url -> $code"
    done
  else
    echo "curl не установлен"
  fi
  echo
else
  sep "NETWORK — CONNECTIVITY"
  echo "Пропущено (SKIP_NET=1)"
fi

echo "--- MTU / link status ---"
run "ip -s link"

sep "NETWORK — LOCAL PORTS / FIREWALL"
run "ss -tulpn | head -n 60"
if has ufw; then run "ufw status verbose"; fi
if has iptables; then run "iptables -L -n -v | head -n 40"; fi
if has nft; then run "nft list ruleset | head -n 60"; fi
if has firewall-cmd; then run "firewall-cmd --list-all"; fi

# ---------- 7b. SSH ----------
sep "SSH SERVICE"
SSHD_UNIT=""
for u in sshd ssh; do
  if svc_active "$u" 2>/dev/null; then SSHD_UNIT="$u"; break; fi
done
if [ -n "$SSHD_UNIT" ]; then
  echo "status: active ($SSHD_UNIT)"
else
  echo "status: NOT active (проверьте systemctl status sshd/ssh вручную)"
fi
run "sshd -T 2>&1 | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|allowusers|allowgroups)'"
echo "--- Config syntax test ---"
run "sshd -t"
echo "--- Listening port(s) ---"
run "ss -tlnp | grep -i ssh"
echo "--- Current sessions (who) ---"
run "who"
echo "--- Active established SSH connections ---"
run "ss -tnp state established '( dport = :22 or sport = :22 )'"
echo "--- Recent auth log: successful/failed logins (last 40) ---"
if [ -f /var/log/auth.log ]; then
  grep -iE 'sshd.*(accepted|failed|invalid user)' /var/log/auth.log | tail -n 40
elif [ -f /var/log/secure ]; then
  grep -iE 'sshd.*(accepted|failed|invalid user)' /var/log/secure | tail -n 40
else
  journalctl -u "$SSHD_UNIT" -S -24h --no-pager 2>/dev/null | grep -iE 'accepted|failed|invalid user' | tail -n 40
fi
echo "--- Failed login attempts count (last 24h) ---"
if [ -f /var/log/auth.log ]; then
  grep -c 'Failed password' /var/log/auth.log
elif [ -f /var/log/secure ]; then
  grep -c 'Failed password' /var/log/secure
fi
if has fail2ban-client; then
  echo "--- fail2ban status ---"
  run "fail2ban-client status"
  run "fail2ban-client status sshd"
fi

# ---------- 8. ПАНЕЛИ УПРАВЛЕНИЯ ----------
sep "CONTROL PANELS"
# Пути логов у панелей не всегда одинаковы между версиями/дистрибутивами —
# пробуем несколько вероятных кандидатов, тихо пропускаем, если не нашли.
panel_status() {
  # panel_status "Имя" unit1 unit2 ...
  local name="$1"; shift
  local u active=""
  for u in "$@"; do
    if svc_active "$u" 2>/dev/null; then active="$u"; break; fi
  done
  [ -n "$active" ] && echo "$name: active ($active)" || echo "$name: сервис не найден активным (проверьте вручную)"
}
panel_log() {
  # panel_log Заголовок file1 file2 ...
  local title="$1"; shift
  local f
  for f in "$@"; do
    if [ -f "$f" ]; then
      echo "--- $title ($f, last 30) ---"
      tail -n 30 "$f"
      return
    fi
  done
}

if [ -d /usr/local/hestia ]; then
  echo "HestiaCP найдена:"
  echo "Full panel configuration omitted (may contain secrets)."
  panel_status "hestia" hestia
  panel_log "HestiaCP log" /usr/local/hestia/log/system.log /usr/local/hestia/log/error/system.log
  echo
fi
if [ -d /usr/local/mgr5 ]; then
  echo "ISPmanager найдена:"
  panel_status "ispmgr" ispmgr
  panel_log "ISPmanager log" /usr/local/mgr5/var/ispmgr.log /var/log/ispmgr.log
  echo
fi
if [ -d /usr/local/fastpanel2 ]; then
  echo "FastPanel найдена:"
  panel_status "fastpanel2" fastpanel2
  echo "Panel error/backend/updater logs: see INCIDENT — CONTROL PANEL / HTTP API / TLS."
  echo
fi
if [ -d /usr/local/directadmin ]; then
  echo "DirectAdmin найдена:"
  panel_status "directadmin" directadmin
  panel_log "DirectAdmin error log" /var/log/directadmin/error.log
  panel_log "DirectAdmin task queue errors" /var/log/directadmin/errortaskq.log
  echo
fi
if [ -d /www/server/panel ]; then
  echo "aaPanel найдена:"
  panel_status "aaPanel" bt bt-panel btpanel
  panel_log "aaPanel error log" /www/server/panel/logs/error.log
  echo
fi
if [ -d /usr/local/vesta ]; then
  echo "VestaCP найдена:"
  panel_status "vesta" vesta
  panel_log "VestaCP system log" /usr/local/vesta/log/system.log
  echo
fi
if [ -d /usr/local/psa ]; then
  echo "Plesk найдена:"
  run "plesk version 2>/dev/null | head -n 5"
  panel_status "plesk (sw-cp-server)" sw-cp-server psa
  panel_log "Plesk panel log" /var/log/plesk/panel.log
  echo
fi
if [ -d /usr/local/cpanel ]; then
  echo "cPanel/WHM найдена:"
  run "cat /usr/local/cpanel/version 2>/dev/null"
  panel_status "cpanel" cpanel cpsrvd
  panel_log "cPanel error log" /usr/local/cpanel/logs/error_log
  echo
fi

if [ -d /usr/local/CyberCP ]; then
  panel_status "CyberPanel" lscpd cyberpanel
  panel_log "CyberPanel error" /usr/local/lscp/logs/error.log /home/cyberpanel/error-logs.txt
fi
if [ -d /home/clp ] || [ -d /etc/cloudpanel ] || has clpctl; then
  panel_status "CloudPanel" cloudpanel nginx
  panel_log "CloudPanel" /home/clp/logs/error.log /var/log/cloudpanel/error.log
fi
if [ -d /etc/webmin ]; then
  panel_status "Webmin/Virtualmin" webmin
  panel_log "Webmin" /var/webmin/miniserv.error /var/log/webmin/miniserv.error
fi
if [ -d /home/keyhelp ]; then
  panel_status "KeyHelp (web stack)" keyhelp apache2
  panel_log "KeyHelp" /var/log/keyhelp/error.log
fi

# ---------- 10. ДОМЕНЫ / DNS ----------
sep "DOMAINS — DNS POINTING TO THIS SERVER"
if [ "${SKIP_NET:-0}" != "1" ]; then
  SERVER_PUBLIC_IP=""
  if has curl; then
    SERVER_PUBLIC_IP=$(curl -q -s --max-time 5 https://api.ipify.org 2>/dev/null || true)
    [ -z "$SERVER_PUBLIC_IP" ] && SERVER_PUBLIC_IP=$(curl -q -s --max-time 5 https://ifconfig.me 2>/dev/null || true)
  fi
  local_ips=$( { audit_cmd ip -o -4 addr show 2>/dev/null | awk '{for(i=1;i<NF;i++)if($i=="inet"){split($(i+1),a,"/");print a[1]}}'; printf '%s\n' "$SERVER_PUBLIC_IP"; } | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u)
  echo "IPv4 адреса интерфейсов и внешний IP: $(printf '%s\n' "$local_ips" | paste -sd, -)"
  echo "Внешний IP сервера (определён автоматически): ${SERVER_PUBLIC_IP:-не удалось определить}"
  echo
  if ((${#AUDIT_DISCOVERED_DOMAINS[@]})); then
    echo "DNS проверяет максимум $AUDIT_MAX_SITES имён; отдельно укажите AUDIT_DOMAIN."
    echo "Найдено доменов в конфигах веб-сервера: ${#AUDIT_DISCOVERED_DOMAINS[@]}"
    echo "(если домен идёт через Cloudflare/другой CDN/прокси — несовпадение IP это нормально, не ошибка)"
    echo
    printf '%-35s %-18s %s\n' "DOMAIN" "A-RECORD" "STATUS"
    checked=0
    printf '%s\n' "${AUDIT_DISCOVERED_DOMAINS[@]}" | while IFS= read -r d; do
      audit_domain_ok "$d" || continue
      ((checked+=1)); [ "$checked" -le "$AUDIT_MAX_SITES" ] || break
      if has dig; then
        resolved=$(audit_cmd dig +time=2 +tries=1 +short A "$d" 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | sort -u)
      elif has getent; then
        resolved=$(audit_cmd getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}' | sort -u)
      else
        resolved=""
      fi
      status=$(audit_dns_status "$resolved" "$local_ips")
      printf '%-35s %-18s %s\n' "$d" "$(printf '%s\n' "${resolved:--}" | paste -sd, -)" "$status"
    done
  else
    echo "Домены в известных конфигах веб-сервера не найдены; нестандартные конфигурации могут требовать отдельной проверки."
  fi
else
  echo "Пропущено (SKIP_NET=1)"
fi

# ---------- 11. PHP-FPM: ВЕРСИИ / ЛИМИТЫ / ПУЛЫ (САЙТЫ) ----------
PHP_FPM_UNITS=""
has systemctl && PHP_FPM_UNITS=$(systemctl list-units --type=service --no-legend 2>/dev/null | awk '{print $1}' | grep -i 'php.*fpm')
PHP_INI_KEYS='^(memory_limit|upload_max_filesize|post_max_size|max_execution_time|max_input_time|max_input_vars|opcache\.enable|opcache\.memory_consumption|display_errors|expose_php)[[:space:]]*='

if has php || [ -n "$PHP_FPM_UNITS" ] || [ -d /etc/php ] || [ -d /etc/php-fpm.d ]; then
  sep "PHP-FPM"
  run "php -v 2>/dev/null | head -n1"
  for u in $PHP_FPM_UNITS; do
    echo "--- $u ---"
    svc_active "$u" && echo "status: active" || echo "status: NOT active"
  done
  [ -z "$PHP_FPM_UNITS" ] && svc_active php-fpm && echo "php-fpm: active"
  echo

  # Debian/Ubuntu-раскладка (Hestia/ISPmanager/FastPanel/VestaCP/DirectAdmin
  # на них обычно и живут): /etc/php/<версия>/fpm/, отдельная версия на сайт.
  PHP_VERSIONS=""
  [ -d /etc/php ] && PHP_VERSIONS=$(find /etc/php -mindepth 1 -maxdepth 1 -type d 2>/dev/null | xargs -n1 basename 2>/dev/null | sort -V)

  if [ -n "$PHP_VERSIONS" ]; then
    for v in $PHP_VERSIONS; do
      echo "--- PHP $v: лимиты и оптимизация ---"
      FPM_BIN=""
      for cand in "php-fpm$v" "php$v-fpm" "/usr/sbin/php-fpm$v"; do
        has "$cand" && { FPM_BIN="$cand"; break; }
      done
      if [ -n "$FPM_BIN" ]; then
        audit_cmd "$FPM_BIN" -i 2>/dev/null | grep -iE "$PHP_INI_KEYS"
      elif [ -f "/etc/php/$v/fpm/php.ini" ]; then
        audit_exec grep -iE "$PHP_INI_KEYS" "/etc/php/$v/fpm/php.ini"
      else
        echo "(не удалось определить: нет бинаря fpm и файла php.ini для этой версии)"
      fi
      POOLDIR="/etc/php/$v/fpm/pool.d"
      if [ -d "$POOLDIR" ]; then
        POOLS=$(find "$POOLDIR" -maxdepth 1 -name '*.conf' 2>/dev/null | xargs -n1 basename 2>/dev/null | sed 's/\.conf$//')
        if [ -n "$POOLS" ]; then
          echo "Сайты/пулы на PHP $v:"
          printf '%s\n' "$POOLS" | sed 's/^/  - /'
        fi
      fi
      for f in "/var/log/php$v-fpm.log" "/var/log/php/$v/fpm.log" "/var/log/php-fpm/$v-error.log"; do
        if [ -f "$f" ]; then
          echo "--- PHP $v FPM error log ($f, last 30) ---"
          tail -n 30 "$f"
          break
        fi
      done
      echo
    done
  elif [ -d /etc/php-fpm.d ]; then
    # RHEL/CentOS-раскладка: обычно одна версия PHP на систему.
    echo "--- PHP: лимиты и оптимизация (RHEL/CentOS layout) ---"
    if has php-fpm; then
      audit_cmd php-fpm -i 2>/dev/null | grep -iE "$PHP_INI_KEYS"
    else
      PHPINI=$(php --ini 2>/dev/null | grep 'Loaded Configuration' | awk '{print $NF}')
      [ -n "$PHPINI" ] && audit_exec grep -iE "$PHP_INI_KEYS" "$PHPINI"
    fi
    POOLS=$(find /etc/php-fpm.d -maxdepth 1 -name '*.conf' 2>/dev/null | xargs -n1 basename 2>/dev/null | sed 's/\.conf$//')
    if [ -n "$POOLS" ]; then
      echo "Сайты/пулы:"
      printf '%s\n' "$POOLS" | sed 's/^/  - /'
    fi
    for f in /var/log/php-fpm/error.log /var/log/php-fpm/www-error.log; do
      if [ -f "$f" ]; then
        echo "--- PHP-FPM error log ($f, last 30) ---"
        tail -n 30 "$f"
        break
      fi
    done
  elif has php; then
    echo "Несколько версий PHP не обнаружено, показываю CLI php.ini:"
    PHPINI=$(php --ini 2>/dev/null | grep 'Loaded Configuration' | awk '{print $NF}')
    [ -n "$PHPINI" ] && audit_exec grep -iE "$PHP_INI_KEYS" "$PHPINI"
  fi
fi

# ---------- 11b. PM2 (Node.js) ----------
if has pm2; then
  sep "PM2 (Node.js process manager)"
  echo "(если приложения запущены под другим пользователем, а скрипт — под root,"
  echo " pm2 может показать пустой список — это ограничение pm2, не ошибка)"
  echo "PM2 process inventory only (pm2 list may start a daemon):"
  ps -eo pid,user,comm | grep -iE "pm2|node" | head -n 30
fi

# ---------- 12. БАЗЫ ДАННЫХ ----------
sep "DATABASES"
if [ -n "$MYSQLADMIN_BIN" ]; then
  echo "--- MySQL/MariaDB ---"
  svc_active mysql 2>/dev/null && echo "status: active (mysql)"
  svc_active mariadb 2>/dev/null && echo "status: active (mariadb)"
  svc_active mysqld 2>/dev/null && echo "status: active (mysqld)"
  audit_exec "$MYSQLADMIN_BIN" --protocol=socket --connect-timeout=3 status
  audit_mysql_inventory "$(audit_bin /www/server/mysql/bin/mariadb /www/server/mysql/bin/mysql mariadb mysql || true)"
  echo "--- Slow / error log tail ---"
  for f in /var/log/mysql/error.log /var/log/mariadb/mariadb.log; do
    [ -f "$f" ] && { echo "[$f]"; tail -n 30 "$f"; }
  done
fi
if has psql; then
  echo "--- PostgreSQL ---"
  svc_active postgresql && echo "status: active"
  PGLOG=$(find /var/log/postgresql -name '*.log' 2>/dev/null | tail -n1)
  [ -n "$PGLOG" ] && { echo "[$PGLOG]"; tail -n 30 "$PGLOG"; }
fi
if has redis-cli; then
  echo "--- Redis ---"
  svc_active redis-server 2>/dev/null && echo "status: active"
  run "redis-cli info memory 2>&1 | grep -E 'used_memory_human|maxmemory_human'"
fi
if has mongod; then
  echo "--- MongoDB ---"
  svc_active mongod && echo "status: active"
fi

# ---------- 13. DOCKER ----------
# Логи падающих контейнеров жёстко ограничены по объёму: если сервер уходит
# в каскадный краш-луп (много контейнеров рестартует одновременно), отчёт
# всё равно не должен раздуваться на тысячи строк и обрываться в терминале.
DOCKER_LOG_MAX_CONTAINERS=8
DOCKER_LOG_TAIL_LINES=15
if has docker; then
  sep "DOCKER"
  if [ -S /var/run/docker.sock ]; then
    # Always inspect this server's system daemon, never a remote Docker context.
    DOCKER_ROWS=$(audit_cmd env -u DOCKER_HOST -u DOCKER_CONTEXT docker -H unix:///var/run/docker.sock ps -a --format '{{.Names}}\t{{.Status}}\t{{.Ports}}' 2>&1)
    DOCKER_RC=$?
    if [ "$DOCKER_RC" = 0 ]; then
      echo "DOCKER_STATE check=local_api status=ok"
      printf 'NAMES\tSTATUS\tPORTS\n'
      printf '%s\n' "$DOCKER_ROWS" | head -n 60
      PROBLEM_CONTAINERS=$(printf '%s\n' "$DOCKER_ROWS" | awk -F '\t' '$2~/^Restarting|\(unhealthy\)/ && $1~/^[A-Za-z0-9][A-Za-z0-9_.-]*$/{print $1}')
      PROBLEM_TOTAL=$(printf '%s\n' "$PROBLEM_CONTAINERS" | grep -c . || true)
      echo "DOCKER_PROBLEMS count=$PROBLEM_TOTAL"
      if [ "$PROBLEM_TOTAL" -gt 0 ]; then
        printf '%s\n' "$PROBLEM_CONTAINERS" | head -n "$DOCKER_LOG_MAX_CONTAINERS" | while IFS= read -r c; do
          echo "[$c]"
          audit_cmd env -u DOCKER_HOST -u DOCKER_CONTEXT docker -H unix:///var/run/docker.sock logs --tail "$DOCKER_LOG_TAIL_LINES" "$c" 2>&1 | cut -c1-1000 | uniq
        done
      fi
      audit_exec env -u DOCKER_HOST -u DOCKER_CONTEXT docker -H unix:///var/run/docker.sock system df
    else
      if [ "$DOCKER_RC" = 124 ] || [ "$DOCKER_RC" = 137 ]; then echo "DOCKER_STATE check=local_api status=timeout"
      else echo "DOCKER_STATE check=local_api status=error"; fi
      printf '%s\n' "$DOCKER_ROWS" | head -n 12
    fi
  else echo "DOCKER_STATE check=local_api status=unavailable reason=no_standard_socket"; fi
  echo "DOCKER_NOTE local API status does not establish image registry, container runtime or application health"
fi

# ---------- 14. SSL-СЕРТИФИКАТЫ ----------
if has certbot; then
  sep "SSL CERTIFICATES (certbot)"
  echo "Local certificate metadata (no certbot invocation):"
  for cert in /etc/letsencrypt/live/*/fullchain.pem; do
    [ -r "$cert" ] || continue
    echo "[$cert]"; audit_cmd openssl x509 -in "$cert" -noout -subject -issuer -dates
  done | head -n 60
fi

# ---------- 15. WIREGUARD / ПРОКСИ ----------
if has wg; then
  sep "WIREGUARD"
  # `wg show` по умолчанию маскирует приватный/preshared ключ строкой "(hidden)";
  # redact_file ниже дополнительно подчищает эти строки на случай нестандартной сборки wg.
  run "wg show all"
fi
if [ "${DOCKER_RC:-1}" = 0 ] && printf '%s\n' "${DOCKER_ROWS:-}" | grep -qiE 'mtproxy|3x-ui|hysteria|teamspeak'; then
  sep "PROXY / GAME CONTAINERS (mtproxy/3x-ui/hysteria/teamspeak)"
  printf '%s\n' "$DOCKER_ROWS" | grep -iE 'mtproxy|3x-ui|hysteria|teamspeak'
fi

# ---------- 16. CRON ----------
sep "CRON JOBS (root)"
if has crontab; then
  audit_cmd crontab -l 2>/dev/null | awk '
    /^[[:space:]]*($|#)/ {next}
    /^[[:space:]]*[A-Za-z_][A-Za-z_0-9]*[[:space:]]*=/ {next}
    /^@/ {print $1, "[command omitted]";next}
    NF>=6 {print $1,$2,$3,$4,$5,"[command omitted]"}
  ' | head -n 40
fi

echo
echo "===================================================="
echo "Сбор данных завершён."
echo "===================================================="
}

# ---------- Сбор во временный буфер (удаляется при штатном выходе) ----------
# Reserve a private spool on a writable filesystem with free blocks/inodes.
# A full /tmp must not prevent diagnosing full disk/inodes. Runtime tmpfs
# fallback is bounded by the same collection caps; never use a public filename.
audit_spool() {
  local base info blocks inodes dir
  local -A tried=()
  for base in "${TMPDIR:-/tmp}" /tmp /run /dev/shm; do
    [[ "$base" == /* && -d "$base" && -w "$base" ]] || continue
    [ -z "${tried[$base]+x}" ] || continue; tried[$base]=1
    if ! has timeout; then return 1; fi
    info=$(audit_cmd df -Pk -- "$base" 2>/dev/null | awk 'NR==2{print $4}') || continue
    [[ "$info" =~ ^[0-9]+$ ]] || continue; blocks="$info"
    info=$(audit_cmd df -Pi -- "$base" 2>/dev/null | awk 'NR==2{print $4}') || continue
    [[ "$info" =~ ^[0-9]+$ ]] || continue; inodes="$info"
    ((blocks>=16384 && inodes>=32)) || continue
    dir=$(mktemp -d -- "$base/server-audit.XXXXXXXX") || continue
    printf '%s\n' "$dir"; return 0
  done
  return 1
}
if ! has timeout; then
  echo "[!] GNU-compatible timeout is required for safe bounded collection; no audit or upload performed." >&2
  exit 2
fi
AUDIT_TMP=$(audit_spool) || { echo "[!] No safe report spool (need 16 MiB and 32 free inodes in TMPDIR, /tmp, /run or /dev/shm); no audit or upload performed." >&2; exit 1; }
if [ "$(dirname "$AUDIT_TMP")" != "${TMPDIR:-/tmp}" ]; then printf '[!] Report spool fallback: %s\n' "$(dirname "$AUDIT_TMP")" >&3; fi
RAW="$AUDIT_TMP/raw"
FINAL="$AUDIT_TMP/final"
cleanup() { rm -f -- "$RAW" "$FINAL" "$AUDIT_TMP/plan" "$AUDIT_TMP/summary" "$AUDIT_TMP/combined" "$AUDIT_TMP/adapt-module" "$AUDIT_TMP/adapt-facts" "$AUDIT_TMP/paste-delete-status" "$AUDIT_TMP/paste-payload" "$AUDIT_TMP/paste-compact" "$AUDIT_TMP/paste-response" "$AUDIT_TMP/paste-nc-error" "$AUDIT_TMP/paste-received"; rmdir -- "$AUDIT_TMP" 2>/dev/null || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

( main_audit ) > "$RAW" 2>&1
MAIN_RC=$?
if [ "$MAIN_RC" -ne 0 ]; then
  echo "[!] Collection returned exit=$MAIN_RC; report may be incomplete." >> "$RAW"
fi

# Collect incident-specific evidence before generic adaptive diagnostics.
( audit_fs_evidence "$RAW" ) >> "$RAW" 2>&1
FS_RC=$?
if [ "$FS_RC" != 0 ]; then printf 'FS_COVERAGE status=error exit=%s\n' "$FS_RC" >> "$RAW"; fi

# Plan from primary evidence, then collect bounded additional evidence.
# Run in a subshell: a failed adaptive check must not discard the primary report.
if audit_incident_plan "$RAW" > "$AUDIT_TMP/plan"; then
  ( audit_adaptive "$AUDIT_TMP/plan" "$RAW" ) >> "$RAW" 2>&1
  ADAPT_RC=$?
  if [ "$ADAPT_RC" != 0 ]; then printf 'ADAPT_CHECK id=engine status=ERROR exit=%s\n' "$ADAPT_RC" >> "$RAW"; fi
else
  printf '\n## INCIDENT — ADAPTIVE DIAGNOSTICS\nADAPT_CHECK id=planner status=ERROR\n' >> "$RAW"
fi
if audit_incident_summary "$RAW" "$MAIN_RC" > "$AUDIT_TMP/summary"; then
  # Preserve original header, then insert summary and all primary/adaptive data.
  if { head -n 6 "$RAW" && cat "$AUDIT_TMP/summary" && tail -n +7 "$RAW"; } > "$AUDIT_TMP/combined" && [ -s "$AUDIT_TMP/combined" ]; then
    mv -- "$AUDIT_TMP/combined" "$RAW" || echo "[!] Summary insertion failed; primary evidence retained." >&3
  else
    echo "[!] Summary insertion failed; primary evidence retained." >&3
  fi
else
  printf '\n[!] Incident summary failed; review primary and adaptive evidence directly.\n' >> "$RAW"
fi
# Raw derivatives must not survive while waiting for upload consent.
rm -f -- "$AUDIT_TMP/plan" "$AUDIT_TMP/summary" "$AUDIT_TMP/combined" "$AUDIT_TMP/adapt-module" "$AUDIT_TMP/adapt-facts"

# Print high-priority incident sections first; explicitly flag opt-in truncation.
RAW_LINES=$(wc -l < "$RAW" 2>/dev/null || echo 0)
if [ "$AUDIT_REPORT_LINES" -gt 0 ] && [ "$RAW_LINES" -gt "$AUDIT_REPORT_LINES" ]; then
  echo "[!] Report truncated: $RAW_LINES lines collected; showing $AUDIT_REPORT_LINES. Increase AUDIT_REPORT_LINES or narrow AUDIT_DOMAIN." >&3
fi
if ! redact_file "$RAW" "$FINAL"; then
  echo "[!] Report redaction failed; raw report will not be printed." >&2
  exit 1
fi
# Never keep the unfiltered report while waiting for user input or deletion.
rm -f -- "$RAW" || echo "[!] Не удалось сразу удалить временный исходный отчёт." >&2

echo
echo "===================================================="
echo "ГОТОВЫЙ ОТЧЁТ — скопируйте всё, что ниже (до финальной черты), и отправьте"
echo "===================================================="
if [ "$AUDIT_REPORT_LINES" = 0 ]; then cat "$FINAL"; else head -n "$AUDIT_REPORT_LINES" "$FINAL"; fi
if [ "$AUDIT_REPORT_LINES" -gt 0 ] && [ "$RAW_LINES" -gt "$AUDIT_REPORT_LINES" ]; then echo "[!] REPORT TRUNCATED: $RAW_LINES collected; $AUDIT_REPORT_LINES displayed."; fi
echo "===================================================="
echo "Конец отчёта. Если терминал обрезает его сверху (маленький буфер"
echo "прокрутки в PuTTY/MobaXterm/Termius) — надёжный способ получить отчёт"
echo "целиком: запустите эту же команду с ЛОКАЛЬНОГО терминала (не внутри"
echo "уже открытой сессии на сервере) с перенаправлением в файл у себя:"
echo "  ssh root@IP_СЕРВЕРА 'curl -fsSL https://raw.githubusercontent.com/lyfreedomitsme/server-audit/main/server_audit.sh | PASTE=0 bash' > report.txt"
echo "Файл report.txt появится у вас на компьютере целиком, без обрезаний."
echo "===================================================="

# ---------- Public paste preparation (local only, before consent) ----------
paste_prepare() {
  local file="$1" cap="$2" compact="$3"
  local size
  size=$(wc -c < "$file")
  [ "$size" -le "$cap" ] && return 0
  [ "$compact" = 1 ] || return 2
  # Keep every section title and prioritize evidence, not just the first N
  # bytes of a large report. LC_ALL=C makes the cap count bytes, not characters.
  # No partial UTF-8 lines: only select complete lines that fit their quota.
  LC_ALL=C awk -v cap="$cap" -v size="$size" -v target="${AUDIT_DOMAIN:-}" '
    function failure_group(x) {
      x=tolower(x)
      if(x ~ /captcha|recaptcha|turnstile/)return "application authentication/CAPTCHA"
      if(x ~ /upstream timed out|connection timed out/)return "upstream timeout"
      if(x ~ /connection refused|no matching listener|no unix socket|no local listener/)return "missing upstream"
      if(x ~ /table.*crash|table.*corrupt|wp_options.*crash/)return "database corruption"
      if(x ~ /oom-kill|killed process|out of memory/)return "OOM"
      if(x ~ /max_children|maximum number of processes/)return "PHP capacity"
      if(x ~ /systemctl disable|systemctl stop|disabled|inactive \(dead\)/)return "autostart/stopped"
      if(x ~ /ah00023|ah01760|mutex.*(failed|create)|semaphore.*(enospc|capacity)/)return "IPC/mutex pressure"
      if(x ~ /filesystem >=|inode usage|no space/)return "storage pressure"
      if(x ~ /http 5[0-9][0-9]|server error/)return "HTTP 5xx"
      if(x ~ /tls failure|ssl handshake|certificate.*(failed|error)/)return "TLS"
      if(x ~ /dns failure|connect failure|http 000/)return "transport"
      if(x ~ /fatal error|segfault|crash/)return "application failure"
      if(x ~ /error|failed|denied/)return "other error"
      return ""
    }
    function priority(t, x) {
      x=tolower(t)
      if(x ~ /^app_components |^app_component |^app_runtime /)return 4
      if(x ~ /^app_component_error .*severity=(fatal|error)|^app_error .*severity=(fatal|error)/)return 10
      if(x ~ /^app_finding|^app_log .*captcha_signals|^app_route .*http (404|5[0-9][0-9])|^app_htaccess .*state=(missing|empty|unreadable)/)return 10
      if(x ~ /^app_route|^app_root|^app_cms|^app_htaccess|^app_summary|^app_override|^app_log|^app_binding|^app_note|^app_metadata|^app_route_config|^app_component_error|^app_error|^app_components|^app_component |^app_stack_mention|^app_log_summary/)return 8
      if(x ~ /^site health:|^site inventory sha256|^db inventory |^panel (finding|protocol)|^package (dnf|yum) (dependency|cached update) check exit=([1-9][0-9]*|100)|^firewall drift|^panel .*\[timeout\]|^panel .*\[tls failure\]|^package apt dependency check exit=[1-9]|^package dpkg audit \(exit=|^package installed (i[^i ]|[^i])|unmet dependencies|depends:.*but|number of update exceeded/)return 10
      if(x ~ /^panel detected |^panel listener |^panel .*http [0-9][0-9][0-9]|^package dpkg audit:|^package apt dependency check|^panel dns |^package candidate |^package installed |^panel protocol |^package (dnf|yum) (dependency|cached update) check|^firewall .*port=/)return 8
      if(target!="" && index(x,tolower(target)))return 7
      if(failure_group(x)!="" && failure_group(x)!="other error")return 6
      if(x ~ /oom-kill|killed process|out of memory|connection refused|upstream timed out|no matching listener|no unix socket|no local listener|server error|connect failure|tls failure|dns failure|timeout|timed out|fatal error|crash|corrupt|no space|inode usage|filesystem >=|max_children|http 5[0-9][0-9]|http 000|failed|disabled|inactive \(dead\)|status=exited|systemctl disable|systemctl stop|error:|denied/)return 5
      if(x ~ /site summary|site .*not checked|^front |^backend |^public |^site |^vhost |oom kills|peak sampled|status [45][0-9][0-9]|endpoint .*xmlrpc|endpoint .*wordpress|ip [0-9]+|active:|autostart|is-enabled|service lifecycle|boot=-1|boot=0|sysv startup|^mem:|^swap:|^\/(dev|www|var)\/|load average/)return 4
      if(x ~ /listen|port|server_name|proxy_pass|fastcgi_pass|pm.max_children|memory_limit|server version|installed|uptime|^total|^status |^ua_class|^endpoint|^\[!\]/)return 3
      if(t ~ /^--- / || t ~ /^\[SECRET MODE\]/)return 2
      return 1
    }
    function section_weight(h) {
      if(h ~ /CONTROL PANEL|PACKAGE MANAGER|FIREWALL \/ SAVED VS LIVE/)return 8
      if(h ~ /TRAFFIC/)return 11
      if(h ~ /FILESYSTEM ACCESS EVIDENCE/)return 10
      if(h ~ /WEB STACK/)return 9
      if(h ~ /SERVICES \/ AUTOSTART/)return 7
      if(h ~ /INCIDENT SUMMARY/)return 12
      if(h ~ /ADAPTIVE DIAGNOSTICS/)return 8
      if(h ~ /IPC \/ KERNEL RESOURCE LIMITS/)return 6
      if(h ~ /WEB \/ PHP \/ DB ERROR|BOOT HISTORY/)return 5
      if(h ~ /CHANGE EVIDENCE|STORAGE|PHP POOLS|CPU \/ MEMORY|DATABASES/)return 3
      if(h ~ /DISK|DOMAINS|LOCAL PORTS/)return 2
      return 1
    }
    function add(t, forced, i) {
      if(t=="")return
      i=++n[section]; line[section,i]=t
      rank[section,i]=(forced?forced:priority(t))
      if(target!="" && index(tolower(t),tolower(target)) && rank[section,i]<8)rank[section,i]=8
      if(i<=3 && rank[section,i]<3)rank[section,i]=3
    }
    function flush_service() {
      if(svc!="" && svc_fields!="")add("SERVICE " svc svc_fields,9)
      svc=""; svc_fields=""; life=""
    }
    function flush_traffic(  basic,detail) {
      if(logname=="")return
      # Do not detach the counters from their source logfile/time window.
      basic="TRAFFIC " logname " " sample
      if(http!="")basic=basic " http=" http
      if(endpoints!="")basic=basic " endpoints=" endpoints
      if(peak!="")basic=basic " peak=" peak
      if(botua!="")basic=basic " ua=" botua
      if(firstip!="")basic=basic " top=" firstip
      if(errorip!="" && errorip!=firstip)basic=basic " worst_sampled_errors=" errorip
      add(basic,9)
      detail="TRAFFIC_DETAIL " logname
      if(ua!="")detail=detail " ua=" ua
      if(topip!="")detail=detail " top=" topip
      if(errorip!="")detail=detail " worst_sampled_errors=" errorip
      if(ua!=""||topip!=""||errorip!="")add(detail,7)
      logname="";sample="";http="";endpoints="";peak="";ua="";botua="";firstip="";topip="";ipnum=0;errmax=0;errorip=""
    }
    function add_http(t, a,d,scheme,type,port,code,timing,status,key,part) {
      split(t,a,/[[:space:]]+/)
      type=a[1]; d=a[2]; scheme=(d ~ /^https:\/\//?"https":"http")
      sub(/^https?:\/\//,"",d);sub(/\/.*/,"",d)
      if(d=="")return 0
      if(!(d in hostseen)){hostseen[d]=++hostcount;hostname[hostcount]=d}
      key=type "_" scheme
      if(type=="BACKEND" && a[3]=="via"){port=a[4];sub(/^.*:/,"",port);key=key ":" port}
      code="UNKNOWN"
      if(match(t,/HTTP [0-9][0-9][0-9]/))code=substr(t,RSTART+5,3)
      if(t ~ /NO MATCHING LISTENER|NO LOCAL LISTENER/)code="NO_LISTENER"
      else if(t ~ /ORIGIN BINDING UNKNOWN OR UNAVAILABLE/)code="ORIGIN_UNKNOWN"
      else if(t ~ /NOT CHECKED/)code="NOT_CHECKED"
      else if(t ~ /TIMEOUT|timed out|curl: \(28\)/)code=code "/TIMEOUT"
      else if(t ~ /CONNECT FAILURE|Connection refused|curl: \(7\)/)code=code "/CONNECT_FAILURE"
      else if(t ~ /TLS FAILURE/)code=code "/TLS_FAILURE"
      else if(t ~ /DNS FAILURE/)code=code "/DNS_FAILURE"
      else if(t ~ /TRANSPORT ERROR/)code=code "/TRANSPORT_ERROR"
      if(match(t,/total=[0-9.]+s/))code=code "/" sprintf("%.3fs",substr(t,RSTART+6,RLENGTH-7)+0)
      part=key "=" code
      probes[d]=probes[d] (probes[d]!=""?",":"") part
      if(code ~ /^(000|5[0-9][0-9]|NO_LISTENER|ORIGIN_UNKNOWN)|FAILURE|TIMEOUT|TRANSPORT_ERROR/)hostbad[d]=1
      return 1
    }
    function flush_http(  i,d) {
      # Error/target hosts before the ordinary successful responses.
      for(i=1;i<=hostcount;i++){
        d=hostname[i]
        add("HTTP_SITE " d " " probes[d],(hostbad[d] || d==target)?10:9)
        delete probes[d];delete hostbad[d];delete hostseen[d];delete hostname[i]
      }
      hostcount=0
    }
    function finish_oom_counts() {
      if(oom_counting && oom_rows==0)add("OOM_COUNT boot=" boot " no victim counts printed (retained sample)",10)
      oom_counting=0;oom_rows=0
    }
    function finish_section() {
      finish_oom_counts();flush_service();flush_traffic();flush_http()
      boot="";error_source="";life=""
    }
    BEGIN {
      section=0; title[0]="## REPORT HEADER"; n[0]=0
      hostcount=0;svc="";logname="";boot=""
    }
    /^## / && length($0)<160 && section<63 {
      finish_section()
      section++; title[section]=$0; n[section]=0; next
    }
    /^[[:space:]]*$/ || /^==+$/ { next }
    {
      t=$0
      if(t ~ /^\[!\] REPORT TRUNCATED:/){add(t,10);next}
      if(title[section] ~ /SERVICES \/ AUTOSTART/){
        if(t ~ /^--- [A-Za-z0-9@_.-]+\.service ---$/){
          flush_service();svc=t;sub(/^--- /,"",svc);sub(/ ---$/,"",svc);next
        }
        if(svc!="" && t ~ /^(LoadState|ActiveState|SubState|Result|NRestarts|ExecMainStatus|UnitFileState|ActiveEnterTimestamp|InactiveEnterTimestamp|MemoryCurrent)=/){
          if(t !~ /=$/){
            sub(/^LoadState=/,"load=",t);sub(/^ActiveState=/,"active=",t);sub(/^SubState=/,"sub=",t)
            sub(/^Result=/,"result=",t);sub(/^NRestarts=/,"restarts=",t);sub(/^ExecMainStatus=/,"exit=",t)
            sub(/^UnitFileState=/,"unit=",t);sub(/^MemoryCurrent=/,"mem=",t)
            sub(/^ActiveEnterTimestamp=/,"started=",t);sub(/^InactiveEnterTimestamp=/,"stopped=",t)
            svc_fields=svc_fields " " t
          }
          next
        }
        if(svc!="" && t ~ /^is-enabled: /){
          sub(/^is-enabled: /,"",t);svc_fields=svc_fields " is-enabled=" t;next
        }
        if(t ~ /^recent lifecycle for /){life=t;add(t,4);next}
        if(t ~ /^--- /){flush_service()}
        if(life!="" && t ~ /^[0-9][0-9][0-9][0-9]-/ && t ~ /Starting|Started|Stopping|Stopped|Failed|failed|oom-kill/){
          add("LIFECYCLE " life " " t,6);next
        }
      }
      if(title[section] ~ /BOOT HISTORY/){
        if(t ~ /^--- kernel OOM\/errors, boot=/){finish_oom_counts();boot=t;sub(/^.*boot=/,"",boot);sub(/ ---$/,"",boot);oom_counting=0;add(t,5);next}
        if(t ~ /^OOM kills in retained window/){oom_counting=1;oom_rows=0;add(t,5);next}
        if(oom_counting && t ~ /^[[:space:]]*[0-9]+[[:space:]]+[^ ]+/){
          oom_rows++;add("OOM_COUNT boot=" boot " victim=" $2 " kills=" $1,10);next
        }
        if(oom_counting && t ~ /^--- /)finish_oom_counts()
        if(t ~ /Out of memory: Killed process/ && boot!=""){add("OOM_EVENT boot=" boot " " t,6);next}
        if(t ~ /^(reboot|shutdown)[[:space:]]/ || t ~ /^[[:space:]]*(-1|0)[[:space:]]+[0-9a-f]+[[:space:]]/){add(t,8);next}
      }
      if(title[section] ~ /WEB STACK/){
        if(t ~ /^(FRONT|BACKEND|PUBLIC) https?:\/\//){if(add_http(t))next}
        if(t ~ /^SITE SUMMARY:|^SITE HEALTH:|^SITE INVENTORY SHA256 /){add(t,10);next}
        if(t ~ /^SITE RESULT /){
          if(t ~ /=[45][0-9][0-9]|=000|=NO_LISTENER|=ORIGIN_UNKNOWN|=NOT_CHECKED|FAILURE|TIMEOUT|TRANSPORT_ERROR/)add(t,10)
          else add(t,8)
          next
        }
        if(t ~ /^SITE [^ ]+ => NOT CHECKED/){add(t,8);next}
        if(t ~ /=> (NO MATCHING LISTENER|NO UNIX SOCKET|UNIX LISTENER PRESENT|LISTENER PRESENT|SOCKET EXISTS)/){add(t,8);next}
        if(t ~ /^LISTEN[[:space:]]/){add(t,7);next}
      }
      if(title[section] ~ /TRAFFIC \/ BOTS/){
        if(t ~ /^At most .*not a full traffic census|^IP may be a reverse proxy|^Logs prioritized/){add(t,8);next}
        if(t ~ /^--- \/.* ---$/){
          flush_traffic();logname=t;sub(/^--- /,"",logname);sub(/ ---$/,"",logname);next
        }
        if(logname!=""){
          if(t ~ /^parsed=/){sample=t;next}
          if(t ~ /^(DISTRIBUTED_BROWSER_SIGNAL|TRAFFIC_SUMMARY|BROWSER_PROFILE|SEARCH_UA|METHOD|LOG_META) /){add("TRAFFIC_DETAIL " logname " " t,(t ~ /^DISTRIBUTED_BROWSER_SIGNAL /?10:7));next}
          if(t ~ /^STATUS [0-9]/){http=http (http!=""?",":"") $2 ":" $3;next}
          if(t ~ /^ENDPOINT /){v=t;sub(/^ENDPOINT /,"",v);endpoints=endpoints (endpoints!=""?";":"") v;next}
          if(t ~ /^UA_CLASS /){
            v=t;sub(/^UA_CLASS /,"",v);ua=ua (ua!=""?";":"") v
            if(v ~ /bot|crawler|automation|scanner|empty UA/)botua=botua (botua!=""?";":"") v
            next
          }
          if(t ~ /^IP /){
            if(++ipnum<=2){v=t;sub(/^IP /,"",v);topip=topip (topip!=""?";":"") v;if(ipnum==1)firstip=v}
            v=t;sub(/^.*499\/5xx=/,"",v);sub(/\).*$/,"",v)
            if(v ~ /^[0-9]+$/ && v+0>errmax){errmax=v+0;errorip=t;sub(/^IP /,"",errorip)}
            next
          }
          if(t ~ /^Peak sampled requests\/min:/){peak=t;sub(/^Peak sampled requests\/min: /,"",peak);next}
          if(t ~ /^--- /)flush_traffic()
        }
      }
      if(t ~ /^(LIVE_CPU|LIVE_CGROUP|CGROUP_SAMPLE|LOAD_SNAPSHOT|DB_ACTIVITY|DB_LOCK_CURRENT|IPC_SEM|IPC_FINDING|IPC_LOG|KERNEL_LIMIT|KERNEL_FINDING) /){add(t,10);next}
      if(t ~ /^FS_(SITE|ROOT|FACT|HTACCESS|ACCESS|COVERAGE|SHARED|SKIP|ENV|WORKER_COVERAGE) /){add(t,10);next}
      if(t ~ /^FS_(PATH|ACL|HTACCESS_ACL|SELINUX|CHECK|WORKER|POLICY) /){add(t,8);next}
      if(t ~ /^DIAG_(FINDING|EVIDENCE|MISSING|COVERAGE|POLICY|NOTE|LINK) /){add(t,10);next}
      if(t ~ /^ADAPT_(PLAN|MODULE|CHECK|TOTAL|POLICY|FACT|TRIGGER) /){add(t,9);next}
      if(t ~ /^ADAPT_COMMAND /){add(t,7);next}
      if(t ~ /^(PACKAGE_STATE|PACKAGE_LOCK|PACKAGE_NOTE|DOCKER_STATE|DOCKER_PROBLEMS|DOCKER_NOTE) /){add(t,9);next}
      if(t ~ /^SERVICE_FINDING /){add(t,10);next}
      if(t ~ /^SYSLOG /){add(t,7);next}
      if(t ~ /^(IPC_SEM_OWNER|IPC_OWNER_NAME) /){add(t,8);next}
      if(title[section] ~ /WEB \/ PHP \/ DB ERROR/){
        if(t ~ /^--- \/.* ---$/){error_source=t;sub(/^--- /,"",error_source);sub(/ ---$/,"",error_source);add(t,4);next}
        if(t ~ /^--- /)error_source=""
        if(error_source!="" && failure_group(t)!="" && t !~ /^\//){t="LOG " error_source " " t}
      }
      # A giant server_name line can contain dozens of aliases; make the
      # primary vhost explicit without absorbing the whole quota.
      if(t ~ /^[^ ]+:[0-9]+ server_name /){
        split(t,a,/[[:space:]]+/); name=a[3];sub(/;$/,"",name)
        if(name ~ /^[[:alnum:]][[:alnum:].-]*\.[[:alnum:].-]+$/ && name !~ /^[0-9.]+$/){add("VHOST " name,8);next}
      }
      add(t,0)
    }
    END {
      finish_section()
      intro="[COMPACT TERMBIN REPORT] Original displayed report: " size " bytes. Selected evidence from every section; omissions are marked. Full report is in the terminal."
      header_bytes=length(intro)+1
      total_weight=0
      for(s=0;s<=section;s++){
        weight[s]=section_weight(title[s]);total_weight+=weight[s]
        header_bytes+=length(title[s])+2+120
      }
      available=cap-header_bytes
      if(available<0)exit 2
      total_used=0
      for(s=0;s<=section;s++){
        quota=int(available*weight[s]/total_weight)
        used=0; selected=0
        # Prefer compact structured evidence before noisy excerpts. A
        # service state, HTTP result, traffic summary and OOM count keep
        # their attribution even if full logs exceed the cap.
        # Reserve the short comparison summary before numerous error rows.
        for(i=1;i<=n[s];i++){
          if(line[s,i] !~ /^(SITE INVENTORY SHA256 |SITE SUMMARY:|SITE HEALTH:|DB INVENTORY |DIAG_FINDING |DIAG_COVERAGE )/)continue
          bytes=length(line[s,i])+1
          if(used+bytes<=quota){keep[s,i]=1;used+=bytes;selected++}
        }
        for(p=10;p>=8;p--){
          for(i=1;i<=n[s];i++){
            if(rank[s,i]!=p || keep[s,i])continue
            bytes=length(line[s,i])+1
            if(used+bytes<=quota){keep[s,i]=1;used+=bytes;selected++}
          }
        }
        # Include one recent specimen from distinct severe failure classes.
        for(p=7;p>=5;p--){
          for(i=n[s];i>=1;i--){
            group=failure_group(line[s,i])
            if(rank[s,i]!=p || keep[s,i] || group=="" || seen[s,group])continue
            bytes=length(line[s,i])+1
            if(used+bytes<=quota){keep[s,i]=1;used+=bytes;selected++;seen[s,group]=1}
          }
        }
        # Primary vhost names and the inventory summary are more useful
        # than long repetitive listener/config lines.
        for(i=1;i<=n[s];i++){
          if(keep[s,i] || line[s,i] !~ /^(VHOST |SITE SUMMARY:)/)continue
          bytes=length(line[s,i])+1
          if(used+bytes<=int(quota*0.78)){keep[s,i]=1;used+=bytes;selected++}
        }
        for(p=4;p>=2;p--){
          for(i=1;i<=n[s];i++){
            if(rank[s,i]!=p || keep[s,i])continue
            bytes=length(line[s,i])+1
            if(used+bytes<=int(quota*0.8)){keep[s,i]=1;used+=bytes;selected++}
          }
        }
        for(p=7;p>=1;p--){
          for(i=1;i<=n[s];i++){
            if(rank[s,i]!=p || keep[s,i])continue
            bytes=length(line[s,i])+1
            if(used+bytes<=quota){keep[s,i]=1;used+=bytes;selected++}
          }
        }
        selected_count[s]=selected
        total_used+=used
      }
      # Quotas for small/empty sections may be unused. Reallocate exactly
      # that space to high-priority records which did not fit elsewhere.
      leftover=available-total_used
      for(p=10;p>=8;p--){
        for(s=0;s<=section;s++){
          for(i=1;i<=n[s];i++){
            if(rank[s,i]!=p || keep[s,i])continue
            bytes=length(line[s,i])+1
            if(bytes<=leftover){
              keep[s,i]=1;leftover-=bytes;selected_count[s]++
            }
          }
        }
      }
      print intro
      for(s=0;s<=section;s++){
        print ""; print title[s]
        for(i=1;i<=n[s];i++)if(keep[s,i])print line[s,i]
        essential_omitted=0
        for(i=1;i<=n[s];i++)if(rank[s,i]>=8 && !keep[s,i])essential_omitted++
        if(selected_count[s]<n[s])printf "[COMPACT] %d evidence/detail records omitted (%d high-priority); full report in terminal.\n",n[s]-selected_count[s],essential_omitted
      }
    }' "$file" > "$AUDIT_TMP/paste-compact" || return 1
  size=$(wc -c < "$AUDIT_TMP/paste-compact")
  [ "$size" -le "$cap" ] || return 1
  mv -- "$AUDIT_TMP/paste-compact" "$file"
  return 3
}
paste_upload() {
  local payload="$1" response="$AUDIT_TMP/paste-response" errors="$AUDIT_TMP/paste-nc-error"
  local help rc
  local args=()
  # OpenBSD netcat on Ubuntu/Debian supports -N: half-close the socket
  # after stdin EOF so Fiche does not wait for its receive timeout.
  help=$(timeout 2s nc -h 2>&1 || true)
  if grep -Eq '(^|[[:space:],])-N([[:space:],]|$)' <<< "$help"; then args+=(-N); fi
  if grep -Eq '(^|[[:space:],])-w([[:space:],]|$)' <<< "$help"; then args+=(-w 15); fi
  timeout -k 2s 25s nc "${args[@]}" "${PASTE_IP:-termbin.com}" 9999 < "$payload" 2>"$errors" | head -c 2048 > "$response"
  rc=${PIPESTATUS[0]}
  PASTE_NC_RC="$rc"
  PASTE_RESPONSE_BYTES=$(wc -c < "$response")
  # A Fiche response can end in CR/LF and NUL. Accept only a single trusted
  # host/slug, then canonicalize to HTTPS. Never retry an ambiguous upload.
  PASTE_URL=$(tr -d '\000\r' < "$response")
  if [[ "$PASTE_URL" =~ ^https?://termbin\.com/([A-Za-z0-9_-]{1,80})[[:blank:]]*$ ]]; then
    PASTE_URL="https://termbin.com/${BASH_REMATCH[1]}"
    return 0
  fi
  PASTE_URL=""
  return 1
}
# Optional legacy public paste. No upload without explicit opt-in; never
# upload with SKIP_NET=1. Deletion is best-effort, not a privacy guarantee.
DO_PASTE=0
PASTE_READY=0
PASTE_PAYLOAD="$AUDIT_TMP/paste-payload"
if [ "${SKIP_NET:-0}" != 1 ]; then
  case "${PASTE:-}" in
    0|n|N|no|NO) ;;
    *)
      if [[ "${PASTE:-}" =~ ^(1|y|Y|yes|YES)$ ]] || { [ -t 1 ] && ( : </dev/tty ) 2>/dev/null; }; then
        # Fiche upstream defaults to 32KiB; the live public service limit
        # is undocumented. Use a conservative default, with explicit override.
        paste_cap="${PASTE_MAX_BYTES:-30000}"
        if [[ ! "$paste_cap" =~ ^[0-9]{4,7}$ ]] || ((10#$paste_cap<4096 || 10#$paste_cap>1048576)); then paste_cap=30000; fi
        paste_cap=$((10#$paste_cap))
        if [ "$AUDIT_REPORT_LINES" = 0 ]; then cat "$FINAL" > "$PASTE_PAYLOAD"; else head -n "$AUDIT_REPORT_LINES" "$FINAL" > "$PASTE_PAYLOAD"; fi
        if [ "$AUDIT_REPORT_LINES" -gt 0 ] && [ "${RAW_LINES:-0}" -gt "$AUDIT_REPORT_LINES" ]; then
          printf '[!] REPORT TRUNCATED: %s source lines, %s displayed.\n' "$RAW_LINES" "$AUDIT_REPORT_LINES" >> "$PASTE_PAYLOAD"
        fi
        paste_original_bytes=$(wc -c < "$PASTE_PAYLOAD")
        compact=1
        [ "${PASTE_MODE:-compact}" = full ] && compact=0
        paste_prepare "$PASTE_PAYLOAD" "$paste_cap" "$compact"; prep_rc=$?
        case "$prep_rc" in
          0) PASTE_READY=1; echo "[*] Termbin: полный отчёт ($paste_original_bytes байт)." ;;
          3) PASTE_READY=1; echo "[!] Termbin: полный отчёт $paste_original_bytes байт превышает лимит $paste_cap. Будет опубликована КОМПАКТНАЯ версия ($(wc -c < "$PASTE_PAYLOAD") байт); полный отчёт выше." ;;
          2) echo "[!] Termbin: отчёт $paste_original_bytes байт больше PASTE_MAX_BYTES=$paste_cap; PASTE_MODE=full, публикация отменена." ;;
          *) echo "[!] Не удалось подготовить компактную версию в лимите; публикация отменена." ;;
        esac
        if [ "$PASTE_READY" = 1 ]; then
          case "${PASTE:-}" in
            1|y|Y|yes|YES) DO_PASTE=1 ;;
            *)
              echo "[!] Опубликовать отчёт на termbin.com? Ссылка публичная, без пароля."
              echo "Запланировано удаление и проверка доступности ссылки. Гарантии конфиденциальности нет."
              echo "Отчёт может содержать IP, домены, логи и нераспознанные секреты."
              while true; do
                printf 'y/N: '
                # Read the exact answer from the TTY even when invoked via curl | bash.
                # EOF/TTY loss must never authorize a public upload.
                if ! IFS= read -r answer </dev/tty; then
                  break
                fi
                case "$answer" in
                  y|Y) DO_PASTE=1; break ;;
                  ""|n|N) break ;;
                  *) echo "[!] Введите y или N (Enter = N)." ;;
                esac
              done ;;
          esac
        fi
      fi ;;
  esac
fi
if [ "$DO_PASTE" = 1 ]; then
  # Termbin allows self-service deletion for ten minutes. Leave time for retries.
  ttl=$(audit_number "${PASTE_TTL:-15}" 15 540)
  if [ "${PASTE_TTL:-15}" = 0 ]; then ttl=0; fi
  PASTE_IP=""
  if ! has nc || ! has timeout; then
    echo "[!] nc/timeout unavailable; public upload skipped."
  elif [ "$ttl" != 0 ] && { ! has curl || { ! has setsid && ! has nohup; }; }; then
    echo "[!] Для проверяемого удаления нужны curl и setsid/nohup. Публикация отменена."
  else
    can_upload=1
    if [ "$ttl" != 0 ]; then
      # Match the IPv4 destination for raw TCP upload and HTTPS deletion.
      # This cannot guarantee the same external source IP behind NAT.
      PASTE_IP=$(curl -q -4 --noproxy '*' --proto '=https' -sS --connect-timeout 4 --max-time 8 \
        -o /dev/null -w '%{remote_ip}' https://termbin.com/) || PASTE_IP=""
      if [[ ! "$PASTE_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        echo "[!] Не удалось определить IPv4 Termbin; публикация без проверяемого удаления отменена."
        can_upload=0
      fi
      # Prepare the worker and select the launcher before uploading anything.
      delete_code=$(cat <<'DELETE_WORKER'
set -u
trap '' HUP INT QUIT
ttl="$1"
slug="$2"
ip="$3"
url="https://termbin.com/$slug"
delete_url="https://termbin.com/delete?slug=$slug"
http_request() {
  local request_timeout="$1"; shift
  curl -q -4 --noproxy '*' --proto '=https' --resolve "termbin.com:443:$ip" \
    -sS --connect-timeout 10 --max-time "$request_timeout" "$@"
}
# Separate the HTTP status from the transport result. HTTP 000 alone does
# not explain whether the server was slow, TLS failed, or TCP was unavailable.
report_curl_error() {
  local method="$1" rc="$2" output="$3" message
  [ "$rc" -ne 0 ] || return 0
  message=$(printf '%s\n' "$output" | grep -m1 '^curl: (' | tr -cd '[:print:]' | cut -c1-240)
  printf '[!] %s curl exit=%s%s\n' "$method" "$rc" "${message:+: $message}"
}
printf '%s\n' DELETE_WORKER_READY
sleep "$ttl"
for attempt in 1 2 3; do
  # The service has a ten-minute self-delete window. Reserve a margin for
  # the earlier upload and GET; do not start another POST after that window.
  remaining=$((570 - SECONDS))
  if [ "$remaining" -le 5 ]; then
    echo '[!] Истекает окно самостоятельного удаления Termbin.'
    break
  fi
  post_timeout=60
  [ "$remaining" -lt "$post_timeout" ] && post_timeout="$remaining"
  deleted=unknown
  response=$(http_request "$post_timeout" -w '\n%{http_code}' -X POST "$delete_url" 2>&1)
  post_rc=$?
  post=${response##*$'\n'}
  [[ "$post" =~ ^[0-9]{3}$ ]] || post=000
  if [[ "$response" =~ \"deleted\"[[:space:]]*:[[:space:]]*true ]]; then deleted=true
  elif [[ "$response" =~ \"deleted\"[[:space:]]*:[[:space:]]*false ]]; then deleted=false; fi
  report_curl_error POST "$post_rc" "$response"
  get_response=$(http_request 15 -o /dev/null -w '\n%{http_code}' -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' "$url" 2>&1)
  get_rc=$?
  get=${get_response##*$'\n'}
  [[ "$get" =~ ^[0-9]{3}$ ]] || get=000
  report_curl_error GET "$get_rc" "$get_response"
  if [ "$get_rc" -eq 0 ] && [[ "$get" =~ ^(404|410)$ ]]; then
    printf '[OK] Ссылка недоступна (HTTP %s; попытка %s/3, POST %s, deleted=%s).\n' "$get" "$attempt" "$post" "$deleted"
    exit 0
  fi
  printf '[!] Попытка %s/3: POST %s, curl exit=%s, deleted=%s, GET %s, curl exit=%s.\n' "$attempt" "$post" "$post_rc" "$deleted" "$get" "$get_rc"
  if [ "$attempt" -lt 3 ]; then sleep "$((attempt * 2))"; fi
done
echo '[!] Удаление НЕ подтверждено. Ссылка может оставаться доступной. Используйте команду ручного удаления выше.'
exit 1
DELETE_WORKER
)
      if has setsid; then
        if setsid --help 2>&1 | grep -q -- '--wait'; then
          delete_launcher=(setsid --wait)
        else
          # BusyBox setsid: prefer a new session even if --wait is missing.
          delete_launcher=(setsid)
        fi
      else
        delete_launcher=(nohup)
      fi
    fi
    if [ "$can_upload" = 0 ]; then
      :
    # Only upload the size-checked and redacted payload once.
    elif paste_upload "$PASTE_PAYLOAD"; then
      slug="${PASTE_URL##*/}"
      worker_ready=0
      if [ "$ttl" != 0 ]; then
        status_file="$AUDIT_TMP/paste-delete-status"
        "${delete_launcher[@]}" bash -c "$delete_code" bash "$ttl" "$slug" "$PASTE_IP" \
          </dev/null >"$status_file" 2>&1 &
        delete_pid=$!
        # Never display the URL before the worker confirms it was started.
        # This closes the Ctrl+C race between showing the URL and launching cleanup.
        for ((i=0;i<40;i++)); do
          if grep -Fxq DELETE_WORKER_READY "$status_file" 2>/dev/null; then
            worker_ready=1
            break
          fi
          sleep 0.05
        done
      fi
      echo "Ссылка: $PASTE_URL"
      echo "[!] Ссылка публичная; данные уже переданы стороннему сервису."
      echo "Ручное удаление (с того же IP):"
      if [ -n "$PASTE_IP" ]; then
        printf '  curl -q -4 --noproxy "*" --resolve "termbin.com:443:%s" -sS -X POST "https://termbin.com/delete?slug=%s"\n' "$PASTE_IP" "$slug"
      else
        printf '  curl -q --noproxy "*" -sS -X POST "https://termbin.com/delete?slug=%s"\n' "$slug"
      fi
      if [ "$ttl" = 0 ]; then
        echo "[!] Автоматическое удаление отключено (PASTE_TTL=0)."
      elif [ "$worker_ready" = 1 ]; then
        echo "[*] Таймер удаления запущен ($ttl сек.). Откройте ссылку и скопируйте отчёт сейчас."
        wait "$delete_pid" || true
        if grep -Eq '^\[OK\]|НЕ подтверждено' "$status_file" 2>/dev/null; then
          sed '/^DELETE_WORKER_READY$/d' "$status_file"
        else
          echo "[!] Не удалось получить результат проверки. Удаление не подтверждено."
        fi
      else
        echo "[!] Не подтверждён запуск удаления. Используйте команду ручного удаления выше."
      fi
    else
      echo "[!] Нет корректной ссылки от Termbin (nc exit=$PASTE_NC_RC, отправляемый размер=$(wc -c < "$PASTE_PAYLOAD") байт, ответ=$PASTE_RESPONSE_BYTES байт)."
      case "$PASTE_NC_RC" in
        124|137) echo "[!] Истёк таймаут соединения/ответа Termbin." ;;
        *) if [ -s "$AUDIT_TMP/paste-nc-error" ]; then
          echo "[!] Диагностика netcat:"
          LC_ALL=C tr -cd '[:print:]\n' < "$AUDIT_TMP/paste-nc-error" | head -c 300
          echo
        fi ;;
      esac
      echo "[!] Публикация могла состояться; удалить неизвестный URL нельзя. Повтор автоматически не выполняется. Используйте локальный отчёт."
    fi
  fi
fi
