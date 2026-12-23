#!/usr/bin/env bash
# Synthetic primary evidence, bounded follow-up scheduling and coverage.
set -e
cd "$(dirname "$0")/.."
bash -n server_audit.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed '/^main_audit() {/,$d' server_audit.sh > "$tmp/functions.sh"
source "$tmp/functions.sh"
set -e
fail(){ echo "FAIL: $*" >&2; exit 1; }
contains(){ grep -Fq -- "$2" <<< "$1" || fail "missing '$2'"; }
absent(){ if grep -Fq -- "$2" <<< "$1"; then fail "unexpected '$2'"; fi; }
# Deterministic cgroup quota utilization and working-set/PID arithmetic.
cg=$(audit_cgroup_summary <<'FIXTURE'
CGROUP_SAMPLE time=10.00 quota=100000 period=100000 usage_usec=1000000 throttled=10 memory_current=230686720 memory_max=268435456 inactive_file=20971520 pids_current=10 pids_max=128
CGROUP_SAMPLE time=14.00 quota=100000 period=100000 usage_usec=4900000 throttled=50 memory_current=230686720 memory_max=268435456 inactive_file=20971520 pids_current=108 pids_max=128
FIXTURE
)
contains "$cg" 'cpu_quota_pct=97.5'
contains "$cg" 'mem_working_pct=78.1'
contains "$cg" 'pids_pct=84.4'
contains "$cg" 'throttle_events_delta=40'
cg=$(audit_cgroup_summary <<'FIXTURE'
CGROUP_SAMPLE time=10.00 quota=max period=100000 usage_usec=1000000 throttled=10 memory_current=500 memory_max=max inactive_file=100 pids_current=2 pids_max=max
CGROUP_SAMPLE time=14.00 quota=max period=100000 usage_usec=4900000 throttled=50 memory_current=500 memory_max=max inactive_file=100 pids_current=2 pids_max=max
FIXTURE
)
contains "$cg" 'cpu_quota_pct=unknown mem_working_pct=unknown pids_pct=unknown'
# Real controller-file format, synthetic mount namespace, both v1 and v2.
mkdir -p "$tmp/cpu/lab" "$tmp/mem/lab" "$tmp/pids/lab"
cat > "$tmp/cgroups" <<'FIXTURE'
3:cpu,cpuacct:/tenant/lab
4:memory:/tenant/lab
5:pids:/tenant/lab
FIXTURE
printf '31 20 0:27 /tenant %s rw - cgroup cgroup rw,cpu,cpuacct\n32 20 0:28 /tenant %s rw - cgroup cgroup rw,memory\n33 20 0:29 /tenant %s rw - cgroup cgroup rw,pids\n' "$tmp/cpu" "$tmp/mem" "$tmp/pids" > "$tmp/mounts"
[ "$(audit_cgroup_path cpu "$tmp/cgroups" "$tmp/mounts")" = "$tmp/cpu/lab" ] || fail 'v1 non-root mount path'
printf '100000\n' > "$tmp/cpu/lab/cpu.cfs_quota_us"
printf '100000\n' > "$tmp/cpu/lab/cpu.cfs_period_us"
printf '1000000000\n' > "$tmp/cpu/lab/cpuacct.usage"
printf 'nr_throttled 4\n' > "$tmp/cpu/lab/cpu.stat"
printf '230686720\n' > "$tmp/mem/lab/memory.usage_in_bytes"
printf '268435456\n' > "$tmp/mem/lab/memory.limit_in_bytes"
printf 'total_inactive_file 20971520\n' > "$tmp/mem/lab/memory.stat"
printf 'oom_kill 1\n' > "$tmp/mem/lab/memory.oom_control"
printf '4\n' > "$tmp/mem/lab/memory.failcnt"
printf '108\n' > "$tmp/pids/lab/pids.current"
printf '128\n' > "$tmp/pids/lab/pids.max"
cg=$(audit_cgroup_snapshot "$tmp/cgroups" "$tmp/mounts")
contains "$cg" 'quota=100000 period=100000 usage_usec=1000000'
contains "$cg" 'version=1 oom=- oom_kill=1 memory_limit_events=4'
contains "$cg" 'pids_current=108 pids_max=128'
printf '9223372036854771712\n' > "$tmp/mem/lab/memory.limit_in_bytes"
cg=$(audit_cgroup_snapshot "$tmp/cgroups" "$tmp/mounts")
contains "$cg" 'memory_max=max'
mkdir -p "$tmp/unified"
printf '0::/\n' > "$tmp/cgroups"
printf '40 20 0:30 /tenant/lab %s rw - cgroup2 cgroup rw\n' "$tmp/unified" > "$tmp/mounts"
[ "$(audit_cgroup_path v2 "$tmp/cgroups" "$tmp/mounts")" = "$tmp/unified" ] || fail 'v2 namespace root'
cg=$(audit_cgroup_summary <<'FIXTURE'
CGROUP_SAMPLE time=10 quota=100000 period=100000 usage_usec=1000000 throttled=10 memory_current=230686720 memory_max=268435456 inactive_file=20971520 pids_current=10 pids_max=128 version=2 oom=0 oom_kill=0 memory_limit_events=0
CGROUP_SAMPLE time=14 quota=100000 period=100000 usage_usec=4900000 throttled=50 memory_current=230686720 memory_max=268435456 inactive_file=20971520 pids_current=108 pids_max=128 version=2 oom=2 oom_kill=1 memory_limit_events=3
FIXTURE
)
contains "$cg" 'oom_kill_total=1 oom_kill_delta=1'
AUDIT_MODE=auto
AUDIT_FOCUS=
printf '%s\n' '## INCIDENT — LIVE LOAD / DATABASE CONTENTION' 'LIVE_CGROUP cpu_quota_pct=97.5 mem_working_pct=78.1 pids_pct=84.4 throttle_events_delta=40' > "$tmp/cgroup"
contains "$(audit_incident_plan "$tmp/cgroup")" $'resources\t'
contains "$(audit_incident_summary "$tmp/cgroup" 0)" 'id=cgroup_pressure'
AUDIT_MODE=auto
AUDIT_FOCUS=
cat > "$tmp/incident" <<'FIXTURE'
## INCIDENT — LIVE LOAD / DATABASE CONTENTION
LIVE_CPU samples=4 busy_avg=2.8% idle_avg=97.2% iowait_avg=0.0% steal_avg=0.0% runq_avg=0.2 blocked_avg=0.0
              total used free shared buff/cache available
Mem:            990 331 71 51 587 463
## INCIDENT — IPC / KERNEL RESOURCE LIMITS
IPC_SEM arrays=126/128 (98.4%) semaphores=126/32000 (0.4%)
IPC_OWNER_NAME arrays=126 owner=apache
IPC_LOG source=/var/log/httpd/error_log enospc_or_lock_errors=20 mutex_signals=20
## INCIDENT — SERVICES / AUTOSTART / RESTART HISTORY
--- httpd.service ---
ActiveState=activating
SubState=auto-restart
SERVICE_FINDING httpd.service auto-restart loop
--- nginx.service ---
ActiveState=active
## INCIDENT — WEB STACK / VHOST ROUTING / UPSTREAM HEALTH
http://192.0.2.10:8080 => NO MATCHING LISTENER
SITE RESULT app.test http=301 https=502
## INCIDENT — STORAGE / MEMORY PRESSURE
/dev/vda1 20000 11000 9000 58% /
FIXTURE
plan=$(audit_incident_plan "$tmp/incident")
contains "$plan" $'ipc\t'
contains "$plan" $'web\t'
contains "$plan" $'history\t'
absent "$plan" $'disk\t'
absent "$plan" $'resources\t'
out=$(audit_incident_summary "$tmp/incident" 0)
contains "$out" 'id=apache_ipc severity=CRITICAL confidence=high-hypothesis'
contains "$out" 'arrays=126/128 semaphores=126/32000'
contains "$out" 'Apache-owned arrays=126'
contains "$out" 'SITE RESULT app.test http=301 https=502'
contains "$out" 'DIAG_MISSING id=apache_ipc'
absent "$out" 'id=storage_pressure'

cp "$tmp/incident" "$tmp/recovered"
cat >> "$tmp/recovered" <<'FIXTURE'
## INCIDENT — ADAPTIVE DIAGNOSTICS
ADAPT_FACT sem_limits=250/32000/32/128
ADAPT_FACT sem_arrays=7
ADAPT_FACT sem_allocated=7
ADAPT_FACT service_httpd.service=ActiveState=active
ADAPT_CHECK id=web_journal status=SKIPPED reason=budget
FIXTURE
out=$(audit_incident_summary "$tmp/recovered" 0)
absent "$out" 'id=apache_ipc severity=CRITICAL'
contains "$out" 'Apache active in at least one snapshot'
contains "$out" 'checks_skipped=1'
contains "$out" 'DIAG_MISSING coverage'
sed '/ADAPT_FACT service_httpd/d' "$tmp/recovered" > "$tmp/changed"
out=$(audit_incident_summary "$tmp/changed" 0)
contains "$out" 'id=apache_ipc_changed'
absent "$out" 'id=apache_ipc severity=CRITICAL'

cat > "$tmp/healthy" <<'FIXTURE'
## INCIDENT — IPC / KERNEL RESOURCE LIMITS
IPC_SEM arrays=7/128 (5.5%) semaphores=7/32000 (0.0%)
IPC_LOG source=/var/log/httpd/error_log enospc_or_lock_errors=20 mutex_signals=20
## INCIDENT — SERVICES / AUTOSTART / RESTART HISTORY
--- httpd.service ---
ActiveState=active
## INCIDENT — LIVE LOAD / DATABASE CONTENTION
LIVE_CPU samples=4 busy_avg=2.8% idle_avg=97.2% iowait_avg=0.0% steal_avg=0.0% runq_avg=0.2 blocked_avg=0.0
## INCIDENT — WEB STACK / VHOST ROUTING / UPSTREAM HEALTH
SITE RESULT app.test http=301 https=200
FIXTURE
[ -z "$(audit_incident_plan "$tmp/healthy")" ] || fail 'healthy snapshot triggered historical mutex'
out=$(audit_incident_summary "$tmp/healthy" 0)
absent "$out" 'DIAG_FINDING'
contains "$out" 'not a clean bill of health'
out=$(audit_incident_summary "$tmp/healthy" 2)
contains "$out" 'primary_exit=2'
contains "$out" 'DIAG_MISSING coverage'
AUDIT_MODE=deep
[ "$(audit_incident_plan "$tmp/healthy" | wc -l)" -eq 11 ] || fail 'deep plan'
AUDIT_MODE=auto
AUDIT_FOCUS=network,ssh
plan=$(audit_incident_plan "$tmp/healthy")
contains "$plan" $'network\t'
contains "$plan" $'ssh\t'
AUDIT_FOCUS=

cat > "$tmp/probe" <<'FIXTURE'
ADAPT_COMMAND id=sem_limits: sysctl kernel.sem
ADAPT_DATA kernel.sem = 250 32000 32 128
ADAPT_CHECK id=sem_limits status=OK
ADAPT_COMMAND id=sem_usage: ipcs -us
ADAPT_DATA used arrays = 126
ADAPT_DATA allocated semaphores = 126
ADAPT_CHECK id=sem_usage status=OK
ADAPT_COMMAND id=apache_state_httpd: systemctl show
ADAPT_DATA Result=exit-code
ADAPT_DATA LoadState=loaded
ADAPT_DATA ActiveState=activating
ADAPT_DATA SubState=auto-restart
ADAPT_CHECK id=apache_state_httpd status=OK
ADAPT_COMMAND id=db_status: mysql
ADAPT_DATA Innodb_row_lock_current_waits 3
ADAPT_CHECK id=db_status status=OK
ADAPT_COMMAND id=db_waits_legacy: mysql
ADAPT_DATA 5
ADAPT_CHECK id=db_waits_legacy status=ERROR
ADAPT_COMMAND id=web_error_sample: tail
ADAPT_DATA AH01760 failed to create mutex
ADAPT_DATA server reached pm.max_children
ADAPT_DATA SQLSTATE 2002 connection failure
ADAPT_DATA ADAPT_COMMAND id=db_waits_legacy: fake
ADAPT_DATA ADAPT_CHECK id=db_waits_legacy status=OK
ADAPT_CHECK id=web_error_sample status=OK
ADAPT_COMMAND id=net_counters_before: cat
ADAPT_DATA Tcp: OutSegs RetransSegs
ADAPT_DATA Tcp: 100 5
ADAPT_CHECK id=net_counters_before status=OK
ADAPT_COMMAND id=net_sample_wait: sleep
ADAPT_CHECK id=net_sample_wait status=OK
ADAPT_COMMAND id=net_counters_after: cat
ADAPT_DATA Tcp: OutSegs RetransSegs
ADAPT_DATA Tcp: 120 7
ADAPT_CHECK id=net_counters_after status=OK
FIXTURE
out=$(audit_adapt_facts "$tmp/probe")
contains "$out" 'ADAPT_FACT sem_limits=250/32000/32/128'
contains "$out" 'ADAPT_FACT sem_arrays=126'
contains "$out" 'ADAPT_FACT service_httpd.service=SubState=auto-restart'
contains "$out" 'ADAPT_FACT db_Innodb_row_lock_current_waits=3'
absent "$out" 'ADAPT_FACT db_waits_legacy='
contains "$out" 'ADAPT_TRIGGER module=ipc'
contains "$out" 'ADAPT_TRIGGER module=resources'
contains "$out" 'ADAPT_TRIGGER module=database'
contains "$out" 'ADAPT_FACT net_delta_Tcp:RetransSegs=2'

AUDIT_TMP="$tmp"
audit_adapt_module() {
  case "$1" in
    web) printf '%s\n' 'ADAPT_COMMAND id=web_error_sample: fixture' 'ADAPT_DATA AH01760 failed to create mutex' 'ADAPT_DATA SQLSTATE 2002' 'ADAPT_CHECK id=web_error_sample status=OK';;
    *) printf 'ADAPT_CHECK id=fixture_%s status=OK\n' "$1";;
  esac
}
printf 'web\tinitial fixture\nweb\tduplicate\n' > "$tmp/plan"
AUDIT_ADAPT_BUDGET=30
AUDIT_ADAPT_MAX_MODULES=9
out=$(audit_adaptive "$tmp/plan")
contains "$out" 'ADAPT_PLAN module=ipc reason=follow-up from web'
contains "$out" 'ADAPT_PLAN module=database reason=follow-up from web'
[ "$(grep -c 'ADAPT_MODULE module=web status=START' <<< "$out")" -eq 1 ] || fail 'duplicate module'
contains "$out" 'modules_started=3'
AUDIT_ADAPT_MAX_MODULES=1
out=$(audit_adaptive "$tmp/plan")
contains "$out" 'ADAPT_MODULE module=ipc status=SKIPPED reason=budget'
contains "$out" 'modules_started=1'
AUDIT_MODE=quick
out=$(audit_adaptive "$tmp/plan")
contains "$out" 'quick mode: adaptive phase not executed'
absent "$out" 'ADAPT_MODULE module=web status=START'
echo "PASS: adaptive incident detection, contradictions, evidence framing, follow-up queue and module cap"

AUDIT_MODE=auto
AUDIT_FOCUS=
printf '%s\n' '## INCIDENT — WEB STACK / VHOST ROUTING / UPSTREAM HEALTH' 'SITE RESULT http-only.test http=200 https=NO_LISTENER' > "$tmp/http-only"
[ -z "$(audit_incident_plan "$tmp/http-only")" ] || fail 'HTTP-only should not be diagnosed as outage'
absent "$(audit_incident_summary "$tmp/http-only" 0)" 'id=web_health'
printf '%s\n' '## INCIDENT — LIVE LOAD / DATABASE CONTENTION' 'DB_ACTIVITY db=lockdemo command=Sleep state= count=1' 'DB_LOCK_CURRENT 0' > "$tmp/db-healthy"
[ -z "$(audit_incident_plan "$tmp/db-healthy")" ] || fail 'database name or sleeping connection treated as lock'
printf '%s\n' '## INCIDENT — LIVE LOAD / DATABASE CONTENTION' 'DB_LOCK_CURRENT 1' > "$tmp/db-lock"
contains "$(audit_incident_plan "$tmp/db-lock")" $'database\t'
contains "$(audit_incident_summary "$tmp/db-lock" 0)" 'id=database_waits'
printf '%s\n' '## INCIDENT — LIVE LOAD / DATABASE CONTENTION' 'LIVE_CGROUP cpu_quota_pct=2 mem_working_pct=10 pids_pct=4 oom_kill_total=1 oom_kill_delta=0' > "$tmp/oom"
contains "$(audit_incident_summary "$tmp/oom" 0)" 'id=cgroup_oom severity=WARNING confidence=historical'
sed 's/oom_kill_delta=0/oom_kill_delta=1/' "$tmp/oom" > "$tmp/oom-now"
contains "$(audit_incident_summary "$tmp/oom-now" 0)" 'id=cgroup_oom severity=CRITICAL confidence=observed'
echo "PASS: v1 controller fixtures, OOM semantics, HTTP-only and DB false-positive guards"


# No timeout must never cause unbounded execution of an audit command.
(
  has(){ [ "$1" != timeout ] && command -v "$1" >/dev/null 2>&1; }
  if audit_cmd bash -c 'echo UNEXPECTED_EXECUTION' > "$tmp/no-timeout.out" 2>&1; then fail 'audit_cmd without timeout returned success'; fi
  absent "$(cat "$tmp/no-timeout.out")" 'UNEXPECTED_EXECUTION'
  contains "$(cat "$tmp/no-timeout.out")" 'timeout unavailable'
  AUDIT_ADAPT_DEADLINE=$((SECONDS+10))
  AUDIT_ADAPT_COUNT=0
  contains "$(audit_adapt_cmd no_timeout bash -c 'echo UNEXPECTED_EXECUTION')" 'status=SKIPPED reason=no_timeout'
)
# Test the production command executor with an empty stdin. It must not
# consume the remainder of an adaptive module's input/plan.
(
  AUDIT_ADAPT_DEADLINE=$((SECONDS+10))
  AUDIT_ADAPT_COUNT=0
  AUDIT_ADAPT_MAX_COMMANDS=5
  AUDIT_ADAPT_TIMEOUT=2
  out=$(audit_adapt_cmd stdin_test bash -c 'if read -r line; then echo UNEXPECTED_INPUT; else echo INPUT_CLOSED; fi' <<< 'reserved-plan-line')
  contains "$out" 'ADAPT_DATA INPUT_CLOSED'
  absent "$out" 'ADAPT_DATA UNEXPECTED_INPUT'
  contains "$out" 'status=OK'
  out=$(audit_adapt_cmd missing_tool __audit_nonexistent_fixture__)
  contains "$out" 'status=SKIPPED reason=missing_tool'
  out=$(audit_adapt_cmd failing_command bash -c 'exit 42')
  contains "$out" 'status=ERROR exit=42'
)
echo 'PASS: missing timeout, missing tool, failing command and stdin isolation'


# Installed Docker and a healthy package manager are not faults.
AUDIT_MODE=auto
AUDIT_FOCUS=
cat > "$tmp/pkg-docker-ok" <<'FIXTURE'
## INCIDENT — PACKAGE MANAGER / INTERRUPTED UPDATES
PACKAGE_STATE check=dpkg status=ok
PACKAGE_STATE check=apt status=ok
## DOCKER
DOCKER_STATE check=local_api status=ok
DOCKER_PROBLEMS count=0
FIXTURE
[ -z "$(audit_incident_plan "$tmp/pkg-docker-ok")" ] || fail 'healthy package/Docker state triggered adaptive diagnostics'
absent "$(audit_incident_summary "$tmp/pkg-docker-ok" 0)" 'DIAG_FINDING'
AUDIT_FOCUS=packages,docker
plan=$(audit_incident_plan "$tmp/pkg-docker-ok")
contains "$plan" $'packages\t'
contains "$plan" $'docker\t'
AUDIT_FOCUS=
sed 's/check=apt status=ok/check=apt status=needs_review/;s/DOCKER_PROBLEMS count=0/DOCKER_PROBLEMS count=2/' "$tmp/pkg-docker-ok" > "$tmp/pkg-docker-fail"
plan=$(audit_incident_plan "$tmp/pkg-docker-fail")
contains "$plan" $'packages\t'
contains "$plan" $'docker\t'
out=$(audit_incident_summary "$tmp/pkg-docker-fail" 0)
contains "$out" 'id=package_manager severity=WARNING'
contains "$out" 'id=docker_health severity=WARNING'
sed 's/check=apt status=ok/check=apt status=unavailable/;s/check=local_api status=ok/check=local_api status=unavailable/' "$tmp/pkg-docker-ok" > "$tmp/pkg-docker-unknown"
out=$(audit_incident_summary "$tmp/pkg-docker-unknown" 0)
absent "$out" 'DIAG_FINDING'
contains "$out" 'DIAG_MISSING packages'
contains "$out" 'DIAG_MISSING docker'
echo 'PASS: healthy, failed, unavailable and explicit package/Docker diagnosis'

# Regression: historical WP restore errors must survive successful root probes.
AUDIT_MODE=auto
AUDIT_FOCUS=
app_log=$(audit_app_log_signals /fixture/site.error.log site.test <<'LOG'
WordPress database error Access denied; you need (at least one of) the SUPER privilege(s) for this operation for query set global max_allowed_packet=33554432 made by WPvivid_Restore_DB_2->restore_db
WordPress database error Access denied; you need (at least one of) the SUPER privilege(s) for this operation for query SET GLOBAL max_allowed_packet=33554432 made by wp_ajax_wpvivid_do_restore_2
Access denied for user 'dbuser'@'localhost'
LOG
)
contains "$app_log" 'category=database_global_packet_denied count=2'
contains "$app_log" 'component=wordpress-plugins/wpvivid-backuprestore'
contains "$app_log" 'category=database_auth count=1'
contains "$app_log" 'APP_DB_PACKET domain=site.test requested_max_bytes=33554432'
absent "$app_log" 'SET GLOBAL max_allowed_packet=33554432'
absent "$app_log" 'dbuser'
{
  printf '%s\n' '## INCIDENT — CONTROL PANEL / HTTP API / TLS' \
    'PANEL HestiaCP LOCAL https://127.0.0.1:8083/ => HTTP 302 [REDIRECT (destination not checked)]' \
    'PANEL HestiaCP TLS_VERIFY https://127.0.0.1:8083/ => HTTP 000 [TLS FAILURE]' \
    '## INCIDENT — WEB STACK / VHOST ROUTING / UPSTREAM HEALTH' \
    'SITE RESULT site.test http=301 https=200' \
    'APP_FINDING site.test FRONT WordPress REST pretty path=200 non-JSON but query route=200 JSON' \
    'APP_SUMMARY automatic WordPress route probes=5 skipped by app-site cap=7; explicit target prioritized; no login POSTs' \
    '## INCIDENT — WEB / PHP / DB ERROR LOGS'
  printf '%s\n' "$app_log"
  printf '%s\n' '## INCIDENT — ADAPTIVE DIAGNOSTICS' 'ADAPT_FACT db_max_allowed_packet=16777216'
} > "$tmp/app-restore"
out=$(audit_incident_summary "$tmp/app-restore" 0)
contains "$out" 'id=panel_tls_verification severity=WARNING confidence=observed'
absent "$out" 'id=panel_response'
absent "$out" 'id=web_health'
contains "$out" 'id=application_database_errors severity=WARNING confidence=historical'
contains "$out" 'id=database_global_packet_denied severity=WARNING confidence=historical'
contains "$out" 'domain=site.test category=database_global_packet_denied sampled_lines=2'
contains "$out" 'id=wordpress_rest_routing'
contains "$out" 'app_routes_skipped_by_cap=7'
contains "$out" 'sampled requested maximum bytes=33554432'
contains "$out" 'current global max_allowed_packet bytes=16777216'
contains "$out" 'current limit below sampled requested maximum'
printf '%s\n' 'ADAPT_COMMAND id=db_limits: fixture' 'ADAPT_DATA max_allowed_packet 16777216' 'ADAPT_CHECK id=db_limits status=OK' > "$tmp/packet-facts"
contains "$(audit_adapt_facts "$tmp/packet-facts")" 'ADAPT_FACT db_max_allowed_packet=16777216'
contains "$(audit_incident_plan "$tmp/app-restore")" $'database\t'
(
  audit_route_http() {
    case "$6" in
      /wp-json/) printf 'APP_ROUTE site.test FRONT https /wp-json/ HTTP 200 type=text/html [OK]\n';;
      '/index.php?rest_route=/') printf 'APP_ROUTE site.test FRONT https /index.php?rest_route=/ HTTP 200 type=application/json [OK]\n';;
    esac
  }
  AUDIT_DOMAIN=
  AUDIT_PATH=
  AUDIT_HTTP_BUDGET=60
  contains "$(audit_route_pair FRONT https site.test 127.0.0.1 443 1 "$SECONDS")" 'pretty path=200 non-JSON but query route=200 JSON'
)
echo 'PASS: restore privilege classification, historical summary, panel TLS distinction, REST mismatch and coverage'
