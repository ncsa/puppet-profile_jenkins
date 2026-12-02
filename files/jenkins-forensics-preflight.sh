#!/bin/bash
# ExecStartPre for jenkins.service, run as root through the "-+" prefix in
# /etc/systemd/system/jenkins.service.d/zz-forensics.conf.
#
# Two jobs, both about surviving a full evidence volume:
#
#   1. create the directories the JVM flags point at (heap dump, JFR repository,
#      GC log) with the right owner, so -Xlog and HeapDumpPath cannot fail for
#      want of a directory;
#   2. free space before the JVM opens its log file.
#
# Why (2) matters: -Xlog:gc*:file=... is fatal when the file cannot be created.
# A 28 GiB heap dump that filled the volume therefore turns into a restart loop
# - the JVM dies during startup, systemd restarts it, it dies again, and after
# StartLimitBurst attempts the unit stays failed.
#
# Deleting evidence to boot the controller is deliberate: the newest dump is
# deleted last, and a controller that cannot start cannot tell us anything.
# Always exits 0 - a "-" prefix in the unit already ignores failure, and this
# script must never be the reason a start is blocked.
set -u
export LC_ALL=C

[ -r /etc/jenkins-forensics.conf ] && . /etc/jenkins-forensics.conf

ROOT=${FORENSICS_ROOT:-/u/jenkins-forensics}
GC=${GC_LOG_DIR:-/u/jenkins-forensics/gc}
OWNER=${JENKINS_USER:-jenkins}
GROUP=${JENKINS_GROUP:-jenkins}
GATE=${MIN_FREE_MB:-35840}

log() { printf 'jenkins-forensics preflight: %s\n' "$*" >&2; }

# 1. directories, same modes the class uses for its own file resources.
install -d -m 0750 -o "$OWNER" -g "$GROUP" \
  "$ROOT" "$ROOT/jfr" "$ROOT/incidents" "$ROOT/state" "$GC" 2>/dev/null || true

free_mb() { df -Pm "$1" 2>/dev/null | awk 'NR==2{print $4}'; }

# Newest first; both compressed and raw, including dumps the hook never renamed
# because it was killed with the cgroup.
dump_list() {
  find "$ROOT" -maxdepth 1 -type f \
    \( -name 'heap-*.hprof' -o -name 'heap-*.hprof.gz' -o -name 'java_pid*.hprof' \) \
    -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2-
}

# 2. delete oldest evidence until both the GC log filesystem and the evidence
#    filesystem are above the gate. Usually the same filesystem, so the loop
#    exits as soon as one dump is removed.
while :; do
  g=$(free_mb "$GC")
  r=$(free_mb "$ROOT")
  g=${g:-0}
  r=${r:-0}
  if [ "$g" -ge "$GATE" ] && [ "$r" -ge "$GATE" ]; then
    break
  fi
  f=$(dump_list | tail -n 1)
  if [ -z "${f:-}" ]; then
    break
  fi
  if rm -f -- "$f" 2>/dev/null; then
    log "deleted $f (gc=${g}MiB root=${r}MiB free, gate ${GATE}MiB)"
  else
    break
  fi
done

# Fallback when the GC logs live on their own filesystem: drop everything but
# the newest log. The JVM rotates and recreates them.
if [ "$(free_mb "$GC" || echo 0)" -lt "$GATE" ]; then
  ls -1t "$GC"/*.log 2>/dev/null | tail -n +2 | while read -r f; do
    rm -f -- "$f" 2>/dev/null && log "deleted rotated GC log $f"
  done
fi

g=$(free_mb "$GC")
r=$(free_mb "$ROOT")
g=${g:-0}
r=${r:-0}
if [ "$g" -lt "$GATE" ] || [ "$r" -lt "$GATE" ]; then
  log "WARNING: still below the ${GATE}MiB gate (gc=${g}MiB root=${r}MiB) and no evidence is left to delete; the JVM may fail to open its GC log"
fi

exit 0
