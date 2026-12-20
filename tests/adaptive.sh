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
[ "$(audit_incident_plan "$tmp/healthy" | wc -l)" -eq 9 ] || fail 'deep plan'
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
