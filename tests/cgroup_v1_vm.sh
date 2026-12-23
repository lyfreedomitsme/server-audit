#!/bin/bash
# Host-side CI harness. Boots a disposable kernel with real cgroup v1 mounts.
set -euo pipefail
export LC_ALL=C
test "$CI" = true
root=$(mktemp -d)
work=$(mktemp -d)
trap 'sudo rm -rf "$root" "$work"' EXIT
mkdir -p "$root"/{bin,sbin,proc,sys,dev,tmp,memload}
cp "$(command -v busybox)" "$root/bin/busybox"
"$root/bin/busybox" --install -s "$root/bin"
# --install uses a host absolute symlink. Repoint applets inside the guest.
for f in "$root"/bin/*; do
  [ -L "$f" ] || continue
  ln -sfn busybox "$f"
done
copy_bin() {
  local src="$1" dst="$2" dep
  rm -f "$root$dst"
  cp -L "$src" "$root$dst"
  while read -r dep; do
    [ -n "$dep" ] || continue
    mkdir -p "$root$(dirname "$dep")"
    cp -L "$dep" "$root$dep"
  done < <(ldd "$src" | awk '/=> \//{print $3} /^[[:space:]]*\//{print $1}')
}
copy_bin "$(command -v bash)" /bin/bash
copy_bin "$(command -v awk)" /bin/awk
# Use exact production functions; no mock sysfs or injected fixture data.
sed -n '/^audit_cgroup_path() {/,/^audit_runtime_pressure() {/p' server_audit.sh | sed '$d' > "$root/functions.sh"
cat > "$root/init" <<'GUEST'
#!/bin/bash
export PATH=/bin:/sbin
export LC_ALL=C
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
set -e
trap 'rc=$?; echo "V1_GUEST_EXIT=$rc"; poweroff -f' EXIT
source /functions.sh
mount -t tmpfs -o size=1m tmpfs /sys/fs/cgroup
mkdir -p /sys/fs/cgroup/{cpu,memory,pids}
mount -t cgroup -o cpu,cpuacct cgroup /sys/fs/cgroup/cpu
mount -t cgroup -o memory cgroup /sys/fs/cgroup/memory
mount -t cgroup -o pids cgroup /sys/fs/cgroup/pids
for c in cpu memory pids; do mkdir "/sys/fs/cgroup/$c/lab"; done
echo 100000 > /sys/fs/cgroup/cpu/lab/cpu.cfs_period_us
echo 50000 > /sys/fs/cgroup/cpu/lab/cpu.cfs_quota_us
echo 134217728 > /sys/fs/cgroup/memory/lab/memory.limit_in_bytes
echo 64 > /sys/fs/cgroup/pids/lab/pids.max
for c in cpu memory pids; do echo $$ > "/sys/fs/cgroup/$c/lab/tasks"; done
echo "V1_GROUND_TRUTH"
cat /proc/self/cgroup
cat /sys/fs/cgroup/cpu/lab/cpu.cfs_quota_us
cat /sys/fs/cgroup/memory/lab/memory.limit_in_bytes
cat /sys/fs/cgroup/pids/lab/pids.max
mount -t tmpfs -o size=80m tmpfs /memload
dd if=/dev/zero of=/memload/payload bs=1M count=64
before=$(audit_cgroup_snapshot)
yes >/dev/null & loadpid=$!
sleep 4
after=$(audit_cgroup_snapshot)
kill "$loadpid"
wait "$loadpid" || true
printf '%s\n%s\n' "$before" "$after"
summary=$(printf '%s\n%s\n' "$before" "$after" | audit_cgroup_summary)
echo "$summary"
grep -q 'version=1' <<< "$summary"
grep -q 'quota=50000 period=100000' <<< "$after"
grep -q 'memory_max=134217728' <<< "$after"
grep -q 'pids_max=64' <<< "$after"
awk '{for(i=1;i<=NF;i++){split($i,a,"=");if(a[1]=="cpu_quota_pct"&&a[2]+0>=75)ok=1}} END{exit !ok}' <<< "$summary"
! grep -q 'mem_working_pct=unknown' <<< "$summary"
! grep -q 'pids_pct=unknown' <<< "$summary"
echo V1_LIVE_PASS
GUEST
chmod +x "$root/init"
sudo mknod "$root/dev/console" c 5 1
sudo mknod "$root/dev/null" c 1 3
kernel="${AUDIT_V1_KERNEL:-/boot/vmlinuz-$(uname -r)}"
if [ -z "${AUDIT_V1_KERNEL:-}" ] && ! sudo test -f "$kernel"; then
  kernel=$(sudo find /boot -maxdepth 1 -name 'vmlinuz-*' -type f | sort | tail -n 1)
fi
test -n "$kernel"
sudo test -f "$kernel"
sudo cp "$kernel" "$work/kernel"
sudo chmod 644 "$work/kernel"
(cd "$root"; sudo find . -print0 | sudo cpio --null -o -H newc 2>/dev/null) | gzip > "$work/initrd"
# Software emulation is slower but works without host KVM privileges.
timeout 150s qemu-system-x86_64 -machine accel=tcg -cpu max -smp 1 -m 384 -nic none -nographic -no-reboot -kernel "$work/kernel" -initrd "$work/initrd" -append "console=ttyS0 rdinit=/init panic=1 cgroup_enable=memory" | tee "$work/serial.log"
grep -q V1_LIVE_PASS "$work/serial.log"
grep -q V1_GUEST_EXIT=0 "$work/serial.log"
