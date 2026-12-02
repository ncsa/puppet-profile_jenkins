#!/bin/bash
# -XX:OnOutOfMemoryError target.
#
# HotSpot writes the heap dump, forks this command without waiting, then
# -XX:+ExitOnOutOfMemoryError tears the JVM down. systemd then stops the unit
# and SIGTERMs everything still in the service cgroup, so this script has only
# a few milliseconds and must not start any work that outlives it: a
# backgrounded gzip here is killed with the cgroup, which is exactly how dumps
# ended up sitting on disk uncompressed forever.
#
# The only thing done here is a rename(2), which is atomic and near-instant.
# Compression, pruning and free-space management live in jenkins-forensics.sh,
# which runs from its own unit and therefore survives the restart. If this
# script loses the race and is killed, the sampler renames the dump instead.
set -u
export LC_ALL=C

[ -r /etc/jenkins-forensics.conf ] && . /etc/jenkins-forensics.conf

ROOT=${FORENSICS_ROOT:-/u/jenkins-forensics}
[ -d "$ROOT" ] || exit 0

ts=$(date -u +%Y%m%dT%H%M%SZ)
printf '%s out-of-memory hook fired (ppid %s)\n' "$ts" "${PPID:-?}" \
  >> "$ROOT/oom.log" 2>/dev/null || true

# -XX:HeapDumpPath=<dir> makes the VM write java_pid<PID>.hprof into that dir.
# The dump may be truncated if the volume filled up while it was written; it is
# renamed anyway so retention can order it by its own mtime.
for f in "$ROOT"/java_pid*.hprof; do
  [ -f "$f" ] || continue
  pid=${f##*/java_pid}
  pid=${pid%.hprof}
  mt=$(date -u -r "$f" +%Y%m%dT%H%M%SZ 2>/dev/null) || mt=$ts
  if mv -f -- "$f" "$ROOT/heap-$mt-pid$pid.hprof" 2>/dev/null; then
    printf '%s renamed dump to %s\n' "$ts" "$ROOT/heap-$mt-pid$pid.hprof" \
      >> "$ROOT/oom.log" 2>/dev/null || true
  fi
done

exit 0
