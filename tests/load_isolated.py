#!/usr/bin/env python3
"""Real bounded load in an isolated CI container; never on customer servers."""
import os, pathlib, re, signal, subprocess, sys, tempfile, time, resource
from contextlib import contextmanager

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "server_audit.sh"
if os.getenv("AUDIT_ISOLATED_LOAD_TEST") != "1":
    sys.exit("Refusing load generation without explicit isolated CI flag")
cg = pathlib.Path("/sys/fs/cgroup")
q, p = (cg / "cpu.max").read_text().split()
assert q != "max" and int(q) <= int(p) * 2, "CPU isolation required"
mem = (cg / "memory.max").read_text().strip()
assert mem != "max" and 268435456 <= int(mem) <= 536870912, "memory isolation required"
pids = (cg / "pids.max").read_text().strip()
assert pids != "max" and int(pids) <= 256, "PID isolation required"
assert os.getenv("CI") == "true", "CI-only"
workers = []
def spawn(code, *args):
    proc = subprocess.Popen([sys.executable, "-c", code, *map(str,args)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    workers.append(proc)
    return proc
def cleanup():
    for proc in workers:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
    for proc in workers:
        try: proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
def audit(label, mode, focus="", budget="20", cap="18"):
    env = dict(os.environ, PASTE="0", SKIP_NET="1", SKIP_HTTP="1",
               AUDIT_MODE=mode, AUDIT_FOCUS=focus, AUDIT_ADAPT_BUDGET=budget,
               AUDIT_ADAPT_MAX_COMMANDS=cap, AUDIT_TIMEOUT="4", AUDIT_PACKAGE_TIMEOUT="5",
               AUDIT_ADAPT_TIMEOUT="8", AUDIT_REPORT_LINES="0")
    # Primary vmstat needs >4s: allow collection with contention.
    env["AUDIT_TIMEOUT"] = "9"
    start=time.monotonic()
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    proc=subprocess.Popen(["bash", str(SCRIPT)], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True, text=True,
                          errors="replace")
    try:
        out, err=proc.communicate(timeout=115)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise AssertionError(f"{label}: audit exceeded 115s")
    elapsed=time.monotonic()-start
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu=(after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime)
    print(f"LOAD_RESULT label={label} elapsed_s={elapsed:.2f} audit_cpu_s={cpu:.2f} child_maxrss_kib={after.ru_maxrss} report_bytes={len(out.encode())} exit={proc.returncode}",flush=True)
    for line in out.splitlines():
        if line.startswith(("LIVE_CGROUP ", "LIVE_CPU ", "DIAG_COVERAGE ", "ADAPT_TOTAL ", "ADAPT_PLAN ", "DIAG_FINDING ", "ADAPT_CHECK id=engine ")):
            print(line[:700],flush=True)
    assert proc.returncode==0, err[-3000:]
    assert "SERVER AUDIT REPORT v4.0.0-beta.4" in out
    assert "DIAG_COVERAGE " in out and "primary_exit=0" in out
    assert "REPORT TRUNCATED" not in out
    assert not re.search(r"unbound variable|syntax error near unexpected token|awk:.*syntax error",out+"\n"+err)
    assert "ADAPT_CHECK id=engine status=ERROR" not in out
    assert "ADAPT_CHECK id=planner status=ERROR" not in out
    totals=re.search(r"ADAPT_TOTAL modules_started=(\d+) commands_started=(\d+)",out)
    if totals:
        assert int(totals[2])<=int(cap)
    assert "ADAPT_CHECK id=engine status=ERROR" not in out
    return out, elapsed

try:
    baseline,_=audit("idle_quick","quick")
    assert "LIVE_CGROUP " in baseline, "cgroup data missing"
    idle_auto,idle_elapsed=audit("idle_auto","auto","disk,network","22","20")
    with tempfile.TemporaryDirectory(prefix="server-audit-load-") as work:
        # Fixed CPU workers, fixed memory, fixed file footprint, small process count.
        for _ in range(2):
            spawn("import time\nend=time.monotonic()+300\nwhile time.monotonic()<end: pass")
        spawn("import time\nb=bytearray(160*1024*1024)\nfor i in range(0,len(b),4096): b[i]=1\ntime.sleep(300)")
        spawn("import os,sys,time\np=sys.argv[1]\nblock=b'x'*(1024*1024)\nend=time.monotonic()+300\nwhile time.monotonic()<end:\n with open(p,'wb') as f:\n  for i in range(16): f.write(block)\n  f.flush(); os.fsync(f.fileno())\n time.sleep(.15)",pathlib.Path(work)/"io.bin")
        for _ in range(12):
            spawn("import time; time.sleep(300)")
        time.sleep(1)
        assert all(w.poll() is None for w in workers), "stress worker exited before audit"
        loaded,loaded_elapsed=audit("mixed_auto","auto","disk,network","22","20")
        match=re.search(r"LIVE_CGROUP cpu_quota_pct=([0-9.]+)",loaded)
        assert match and float(match[1])>=80, "failed to detect CPU quota saturation"
        assert "DIAG_FINDING id=cgroup_pressure" in loaded
        assert "ADAPT_PLAN module=resources" in loaded
        assert "ADAPT_PLAN module=disk" in loaded
        assert "ADAPT_PLAN module=network" in loaded
        assert all(w.poll() is None for w in workers), "stress did not last through audit"
        print(f"LOAD_COMPARISON same_profile_idle_s={idle_elapsed:.2f} loaded_s={loaded_elapsed:.2f} wall_ratio={loaded_elapsed/max(idle_elapsed,.001):.2f}",flush=True)
        budget,_=audit("mixed_tight_budget","auto","ipc,resources,disk,network","3","2")
        assert "reason=budget" in budget, "budget skip not surfaced"
        assert "DIAG_MISSING coverage" in budget, "incomplete coverage not surfaced"
        assert all(w.poll() is None for w in workers), "stress did not last through tight-budget audit"
    print("PASS: real CPU/memory/IO/process load, cgroup detection, complete report, adaptive budget")
finally:
    cleanup()
