#!/usr/bin/env python3
"""Real incident integration tests. Run ONLY in disposable offline CI containers."""
import os, pathlib, re, signal, subprocess, sys, tempfile, time, urllib.request, concurrent.futures
from contextlib import contextmanager
ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"server_audit.sh"
scenario=sys.argv[1]
assert os.getenv("CI")=="true" and os.getenv("AUDIT_ISOLATED_LOAD_TEST")=="1"
cg=pathlib.Path("/sys/fs/cgroup")
q,p=(cg/"cpu.max").read_text().split()
assert q!="max" and int(q)<=int(p)*2
assert int((cg/"pids.max").read_text())<=256
assert int((cg/"memory.max").read_text())<=1073741824
workers=[]
def start(args, **kw):
    p=subprocess.Popen(args, start_new_session=True, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kw)
    workers.append(p);return p
def stop(p):
    if p.poll() is None:
        os.killpg(p.pid,signal.SIGTERM)
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL);p.wait()
def call(args, timeout=15, **kw):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,timeout=timeout,text=True,**kw)
def wait_for(fn, timeout=20):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            if fn():return
        except (OSError,subprocess.SubprocessError):pass
        time.sleep(.2)
    raise AssertionError("service or incident did not reach expected state")
def audit(label, mode="auto", focus="", domain="", http=False, spool_from=None):
    env=dict(os.environ,PASTE="0",SKIP_NET="1",SKIP_HTTP="0" if http else "1",AUDIT_MODE=mode,AUDIT_FOCUS=focus,AUDIT_DOMAIN=domain,AUDIT_REPORT_LINES="0",AUDIT_TIMEOUT="9",AUDIT_PACKAGE_TIMEOUT="6",AUDIT_ADAPT_BUDGET="40",AUDIT_ADAPT_MAX_COMMANDS="36",AUDIT_ADAPT_TIMEOUT="8",AUDIT_MAX_SITES="5",AUDIT_HTTP_TIMEOUT="3",AUDIT_HTTP_BUDGET="18",AUDIT_BOT_LINES="1000")
    if spool_from is not None: env["TMPDIR"]=str(spool_from)
    t=time.monotonic()
    p=subprocess.Popen(["bash",str(SCRIPT)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors="replace",start_new_session=True)
    try:out,err=p.communicate(timeout=150)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid,signal.SIGKILL);p.communicate();raise
    print(f"INCIDENT_RESULT scenario={label} elapsed_s={time.monotonic()-t:.2f} bytes={len(out.encode())} exit={p.returncode}",flush=True)
    for line in out.splitlines():
        if line.startswith(("DIAG_","LIVE_CGROUP ","SITE RESULT ","DB_LOCK_CURRENT ","ADAPT_PLAN ","ADAPT_TOTAL ","ADAPT_FACT db_","ADAPT_CHECK ","ADAPT_COMMAND id=disk_top:","ADAPT_COMMAND id=inode_top:","[!] filesystem","[!] inode usage")):
            print(line[:800],flush=True)
    assert p.returncode==0,err[-2500:]
    if spool_from is not None:
        assert "Report spool fallback:" in err, err[-2500:]
        print("PASS: report spool fallback when requested filesystem is full",flush=True)
    assert "primary_exit=0" in out and "DIAG_COVERAGE " in out
    assert "REPORT TRUNCATED" not in out
    assert not re.search(r"unbound variable|syntax error near unexpected token|awk:.*syntax error",out+"\n"+err)
    assert "ADAPT_CHECK id=engine status=ERROR" not in out
    return out
def require(out, text):
    assert text in out, f"missing {text}"
def http():
    req=urllib.request.Request("http://127.0.0.1/",headers={"Host":"audit.test"})
    try:
        with urllib.request.urlopen(req,timeout=4) as r:return r.status
    except urllib.error.HTTPError as e:return e.code
    except (OSError,TimeoutError):return 0
def web():
    # nginx -> Apache event MPM -> real PHP-FPM, all loopback/offline.
    pathlib.Path("/run/php").mkdir(exist_ok=True)
    pathlib.Path("/var/www/html/index.php").write_text("<?php usleep(700000); echo 'audit fixture'; ?>")
    pathlib.Path("/etc/nginx/sites-enabled/default").unlink(missing_ok=True)
    pathlib.Path("/etc/nginx/conf.d/audit.conf").write_text("""server {
 listen 80;
 server_name audit.test;
 root /var/www/html;
 location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_read_timeout 1s;
 }
}
""")
    pathlib.Path("/etc/apache2/ports.conf").write_text("Listen 127.0.0.1:8080\n")
    pathlib.Path("/etc/apache2/sites-available/000-default.conf").write_text("""<VirtualHost 127.0.0.1:8080>
 ServerName audit.test
 DocumentRoot /var/www/html
 DirectoryIndex index.php
 <FilesMatch "\\.php$">
  SetHandler "proxy:unix:/run/php/audit.sock|fcgi://localhost/"
 </FilesMatch>
 ErrorLog /var/log/apache2/error.log
</VirtualHost>
""")
    call(["a2enmod","proxy","proxy_fcgi","setenvif"])
    pool=pathlib.Path("/etc/php/8.3/fpm/pool.d/www.conf")
    pool.write_text("""[www]
user = www-data
group = www-data
listen = /run/php/audit.sock
listen.owner = www-data
listen.group = www-data
pm = dynamic
pm.max_children = 1
pm.start_servers = 1
pm.min_spare_servers = 1
pm.max_spare_servers = 1
""")
    php=start(["php-fpm8.3","-F"])
    apache=start(["apache2ctl","-D","FOREGROUND"])
    nginx=start(["nginx","-g","daemon off;"])
    wait_for(lambda:http()==200)
    print("GROUND_TRUTH web_baseline HTTP=200 PHP-FPM=running Apache=running Nginx=running",flush=True)
    good=audit("web_healthy",domain="audit.test",http=True)
    require(good,"SITE RESULT audit.test http=200")
    assert "DIAG_FINDING id=web_health " not in good, "HTTP-only false outage"
    # Local bounded concurrency against our own disposable test web server.
    client_code="""import concurrent.futures,time,urllib.request
end=time.monotonic()+120
def work():
 while time.monotonic()<end:
  try:
   with urllib.request.urlopen(urllib.request.Request('http://127.0.0.1/',headers={'Host':'audit.test'}),timeout=3) as r:r.read()
  except Exception:pass
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as e:
 list(e.map(lambda _:work(),range(8)))
"""
    client=start([sys.executable,"-c",client_code])
    wait_for(lambda:http() in (502,504))
    print("GROUND_TRUTH web_worker_saturation max_children=1 local_clients=8 nginx_timeout=1s",flush=True)
    loaded=audit("web_saturation",domain="audit.test",http=True)
    require(loaded,"ADAPT_PLAN module=web")
    require(loaded,"DIAG_FINDING id=web_worker_capacity")
    stop(client);time.sleep(3)
    # Kill the actual backend, not merely inject an error into a log.
    stop(apache)
    wait_for(lambda:http()==502)
    print("GROUND_TRUTH apache_stopped nginx_HTTP=502",flush=True)
    down=audit("apache_backend_down",domain="audit.test",http=True)
    require(down,"SITE RESULT audit.test http=502")
    require(down,"DIAG_FINDING id=web_health")
    require(down,"NO MATCHING LISTENER")
    print("PASS: real Nginx/Apache/PHP-FPM baseline, worker saturation, backend outage",flush=True)
def database():
    pathlib.Path("/run/mysqld").mkdir(exist_ok=True)
    call(["chown","mysql:mysql","/run/mysqld"])
    # Distribution packages initialize this disposable data directory at build time.
    db=start(["mariadbd","--user=mysql","--skip-networking","--innodb-buffer-pool-size=64M","--max-connections=30"])
    wait_for(lambda:call(["mariadb-admin","--protocol=socket","ping"]).strip().endswith("alive"))
    def sql(q):return call(["mariadb","--protocol=socket","-N","-B","-e",q])
    sql("CREATE DATABASE audit_lab; CREATE TABLE audit_lab.t(id INT PRIMARY KEY,v INT) ENGINE=InnoDB; INSERT INTO audit_lab.t VALUES(1,0);")
    holder=start(["mariadb","--protocol=socket","-e","START TRANSACTION; UPDATE audit_lab.t SET v=1 WHERE id=1; DO SLEEP(120); ROLLBACK;"])
    time.sleep(.5)
    waiter=start(["mariadb","--protocol=socket","-e","SET SESSION innodb_lock_wait_timeout=120; UPDATE audit_lab.t SET v=2 WHERE id=1;"])
    wait_for(lambda:int(sql("SHOW GLOBAL STATUS LIKE 'Innodb_row_lock_current_waits'").split()[-1])>=1)
    print("GROUND_TRUTH database current_row_lock_waits="+sql("SHOW GLOBAL STATUS LIKE 'Innodb_row_lock_current_waits'").split()[-1],flush=True)
    out=audit("mariadb_lock")
    require(out,"DB_LOCK_CURRENT 1")
    require(out,"ADAPT_PLAN module=database")
    require(out,"DIAG_FINDING id=database_waits")
    require(out,"ADAPT_FACT db_Innodb_row_lock_current_waits=1")
    stop(waiter);stop(holder)
    wait_for(lambda:int(sql("SHOW GLOBAL STATUS LIKE 'Innodb_row_lock_current_waits'").split()[-1])==0)
    recovered=audit("mariadb_recovered")
    assert "DIAG_FINDING id=database_waits" not in recovered
    print("PASS: real InnoDB lock contention and recovery",flush=True)
def oom():
    # Disposable cgroup only; high score biases kernel toward this test child.
    mem=int((cg/"memory.max").read_text())
    assert mem<=384*1024*1024
    before=int(dict(line.split() for line in (cg/"memory.events").read_text().splitlines())["oom_kill"])
    victim=start([sys.executable,"-c","import time\nopen('/proc/self/oom_score_adj','w').write('900')\na=[]\nwhile True:\n a.append(bytearray(8*1024*1024));time.sleep(.02)"])
    victim.wait(timeout=30)
    after=int(dict(line.split() for line in (cg/"memory.events").read_text().splitlines())["oom_kill"])
    assert victim.returncode==-9 and after>before,(victim.returncode,before,after)
    print(f"GROUND_TRUTH real_oom victim_exit={victim.returncode} oom_kill_before={before} after={after}",flush=True)
    out=audit("oom_after_kill")
    require(out,"DIAG_FINDING id=cgroup_oom")
    require(out,"oom_kill_total="+str(after))
    require(out,"ADAPT_PLAN module=resources")
    print("PASS: real kernel OOM kill detected after victim exit",flush=True)
def storage():
    # Two distinct tiny mounts preconfigured by docker --tmpfs, not the host disk.
    paths=[pathlib.Path("/mnt/audit-blocks"),pathlib.Path("/mnt/audit-inodes")]
    for path in paths:
        assert os.path.ismount(path)
        v=os.statvfs(path)
        assert v.f_blocks*v.f_frsize<=32*1024*1024 and v.f_files<=10000
    with (paths[0]/"fill").open("wb") as f:
        try:
            for i in range(32):f.write(b"x"*1024*1024);f.flush()
        except OSError as e:assert e.errno==28
    for i in range(2000):
        try:(paths[1]/str(i)).touch(exist_ok=False)
        except OSError as e:assert e.errno==28;break
    for path in paths:
        print("GROUND_TRUTH "+call(["df","-P",str(path)]).strip().replace("\n"," | "),flush=True)
        print("GROUND_TRUTH "+call(["df","-Pi",str(path)]).strip().replace("\n"," | "),flush=True)
    assert os.statvfs(paths[0]).f_bavail==0 and os.statvfs(paths[1]).f_favail==0
    out=audit("disk_and_inode_full",spool_from=paths[0])
    require(out,"DIAG_FINDING id=storage_pressure")
    require(out,"ADAPT_PLAN module=disk")
    assert re.search(r"\[!\] filesystem.*100%.*audit-blocks",out)
    assert re.search(r"\[!\] inode usage.*100%.*audit-inodes",out)
    assert re.search(r"ADAPT_COMMAND id=disk_top:.* /mnt/audit-blocks(?:\n|$)",out), "block-full mount not selected for scan"
    assert re.search(r"ADAPT_COMMAND id=inode_top:.* /mnt/audit-inodes(?:\n|$)",out), "inode-full mount not selected for scan"
    assert not re.search(r"\[!\] (?:filesystem|inode usage).* /proc/acpi(?:\n|$)",out), "masked proc mount incorrectly flagged"
    print("PASS: real ENOSPC for blocks and inodes on dedicated bounded tmpfs",flush=True)
try:
    {"web":web,"database":database,"oom":oom,"storage":storage}[scenario]()
finally:
    for p in reversed(workers):stop(p)
