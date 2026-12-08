#!/bin/bash
# Cheap, space-bounded JVM evidence capture for the Jenkins controller.
#
# Runs every few minutes from jenkins-forensics.timer as the *jenkins* user,
# because jcmd can only attach to a JVM owned by the same UID.
#
# Ladder (evaluated once per JVM generation, state keyed on pid+starttime):
#   baseline (<50%)  jcmd GC.class_histogram   -> the "before" picture for diffing
#   >=70%            jcmd Thread.print + fd/thread/ssh counters
#   >=80%            jcmd GC.class_histogram   -> the "after" picture (forces one full GC)
#   >=88%            jcmd JFR.dump             -> allocation stacks + path-to-GC-roots
#   >=95% (armed)    jcmd GC.heap_dump -gz=1   -> only if HEAP_DUMP_PERCENT > 0
#
# Before any of that it maintains the evidence directory: renames dumps the OOM
# hook did not get to, prunes to KEEP_HEAP_DUMPS, deletes the oldest dump when
# the volume is below MIN_FREE_MB, and compresses one dump per run. That part
# runs even when the controller is down, which is the case that matters after a
# crash loop filled the volume.
#
# Everything it writes is bounded by count; /etc/tmpfiles.d/jenkins-forensics.conf
# bounds it by age as a backstop.
set -u
export LC_ALL=C

[ -r /etc/jenkins-forensics.conf ] && . /etc/jenkins-forensics.conf

ROOT=${FORENSICS_ROOT:-/u/jenkins-forensics}
JFR_NAME=${JFR_NAME:-jenkins}
MIN_FREE_MB=${MIN_FREE_MB:-35840}
KEEP_DUMPS=${KEEP_HEAP_DUMPS:-2}
KEEP_SMALL=${KEEP_SMALL:-20}
KEEP_JFR=${KEEP_JFR_DUMPS:-${KEEP_JFR:-4}}
COMPRESS_DUMPS=${COMPRESS_DUMPS:-1}
THR_PCT=${THREAD_PERCENT:-70}
HIST_PCT=${HISTOGRAM_PERCENT:-80}
HIST_MAX=${HISTOGRAM_MAX_PERCENT:-85}
JFR_PCT=${JFR_PERCENT:-88}
DUMP_PCT=${HEAP_DUMP_PERCENT:-0}
JCMD=${JCMD:-jcmd}
JCMD_TIMEOUT=${JCMD_TIMEOUT:-120}
DUMP_TIMEOUT=${DUMP_TIMEOUT:-1800}

log() { printf 'jenkins-forensics: %s\n' "$*" >&2; }

# jcmd blocks whenever the JVM cannot reach a safepoint: a full GC forced by
# GC.class_histogram on an almost-full heap, a wedged diagnostic command, an
# attach mechanism that is still busy with an earlier call. Unbounded, one such
# call turns this oneshot unit into an hour-long hang that collects nothing -
# which is what happened on 2026-12-04 (sampler killed by TimeoutStartSec every
# hour, no heap.csv row written for four days). Every call is bounded and a
# timeout is logged so the journal names the command that did not answer.
jcmd_run() {
  local out=$1 cmd=$2 t=$JCMD_TIMEOUT rc
  shift 2
  if [ "$cmd" = GC.heap_dump ]; then t=$DUMP_TIMEOUT; fi
  if [ "$out" = - ]; then
    timeout "$t" "$JCMD" "$PID" "$cmd" "$@" 2>/dev/null
  else
    timeout "$t" "$JCMD" "$PID" "$cmd" "$@" > "$out" 2>/dev/null
  fi
  rc=$?
  if [ "$rc" -eq 124 ]; then
    log "jcmd $cmd timed out after ${t}s: the JVM did not answer attach"
  fi
  return $rc
}

# =============================================================================
# Evidence maintenance
#
# This runs in this unit's own cgroup, so it survives the Jenkins restart. The
# OOM hook and ExecStopPost cannot do this work: they are forked into the
# service cgroup and systemd SIGTERMs the cgroup the moment the JVM exits, so
# any compression started there dies and leaves an uncompressed dump behind.
# For the same reason every step here is foreground - a backgrounded child of
# a oneshot unit is killed as soon as this script exits.
#
# Order matters: rename first so retention sees the real dump names, prune to
# the keep count, free space if the volume is below the gate, then compress the
# newest dump (the one retention is meant to preserve) and prune again.
# =============================================================================

free_mb() { df -Pm "$1" 2>/dev/null | awk 'NR==2{print $4}'; }

# Newest first, raw and compressed, including dumps the hook never renamed.
dump_list() {
  find "$ROOT" -maxdepth 1 -type f \
    \( -name 'heap-*.hprof' -o -name 'heap-*.hprof.gz' -o -name 'java_pid*.hprof' \) \
    -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2-
}

compress_file() {
  if command -v ionice >/dev/null 2>&1; then
    nice -n 19 ionice -c 3 gzip -1 -- "$1"
  else
    nice -n 19 gzip -1 -- "$1"
  fi
}

# A dump named java_pid<N>.hprof means the OOM hook was killed before its
# rename won the race. Order it by the file's own mtime, not by now.
reap_dumps() {
  local f pid mt
  for f in "$ROOT"/java_pid*.hprof; do
    [ -f "$f" ] || continue
    pid=${f##*/java_pid}
    pid=${pid%.hprof}
    mt=$(date -u -r "$f" +%Y%m%dT%H%M%SZ 2>/dev/null) || mt=$(date -u +%Y%m%dT%H%M%SZ)
    if mv -f -- "$f" "$ROOT/heap-$mt-pid$pid.hprof" 2>/dev/null; then
      log "reaped un-renamed dump $f"
    fi
  done
}

prune_dumps() {
  local f
  dump_list | tail -n +$((KEEP_DUMPS + 1)) | while read -r f; do
    rm -f -- "$f" 2>/dev/null && log "pruned $f"
  done
}

# Availability of the controller beats old evidence: if the volume is below the
# gate, delete the oldest dump until it is not. The newest is deleted last.
ensure_free() {
  local gate=$MIN_FREE_MB f avail
  while :; do
    avail=$(free_mb "$ROOT")
    avail=${avail:-0}
    [ "$avail" -lt "$gate" ] || break
    f=$(dump_list | tail -n 1)
    [ -n "${f:-}" ] || break
    rm -f -- "$f" 2>/dev/null || break
    log "deleted $f: ${avail}MiB free is below the ${gate}MiB gate"
  done
}

# One dump per run, newest first, and only once it is stable (the JVM that
# wrote it is long gone and a restart has happened) and there is room for the
# output: gzip needs the source and the result on disk at the same time.
compress_newest_dump() {
  [ "$COMPRESS_DUMPS" = "1" ] || return 0
  local f size need avail
  f=$(dump_list | grep -E '\.hprof$' | head -n 1)
  [ -n "${f:-}" ] || return 0
  if [ -n "$(find "$f" -maxdepth 0 -mmin -10 2>/dev/null)" ]; then
    log "not compressing $f yet: written less than 10 minutes ago"
    return 0
  fi
  size=$(stat -c %s -- "$f" 2>/dev/null || echo 0)
  need=$(( size / 1048576 / 4 + 512 ))
  avail=$(free_mb "$ROOT")
  avail=${avail:-0}
  if [ "$avail" -lt "$need" ]; then
    log "not compressing $f: needs about ${need}MiB free, have ${avail}MiB"
    return 0
  fi
  log "compressing $f ($((size / 1048576))MiB)"
  rm -f -- "$f.gz" 2>/dev/null
  if compress_file "$f"; then
    log "compressed $f"
  else
    rm -f -- "$f.gz" 2>/dev/null
    log "gzip failed on $f"
  fi
}

maintain_evidence() {
  [ -d "$ROOT" ] || return 0
  reap_dumps
  prune_dumps
  ensure_free
  compress_newest_dump
  prune_dumps
}

# Runs before the JVM liveness check on purpose: this is exactly when a crash
# loop has filled the volume and nothing else is going to clean it up.
maintain_evidence

PID=$(systemctl show -p MainPID --value jenkins 2>/dev/null || true)
case "${PID:-0}" in '' | 0) exit 0 ;; esac
[ -d "/proc/$PID" ] || exit 0

# Prefer the jcmd that ships with the JRE the controller actually runs: jcmd's
# attach protocol is not guaranteed across JDK versions.
JAVA_EXE=$(readlink -f "/proc/$PID/exe" 2>/dev/null || true)
if [ -n "${JAVA_EXE:-}" ] && [ -x "$(dirname "$JAVA_EXE")/jcmd" ]; then
  JCMD="$(dirname "$JAVA_EXE")/jcmd"
fi
[ -x "$JCMD" ] || JCMD=$(command -v jcmd 2>/dev/null || true)
[ -n "${JCMD:-}" ] && [ -x "$JCMD" ] || { log "no usable jcmd"; exit 1; }

# $22 of /proc/<pid>/stat is the start time in clock ticks: a stable generation id.
START=$(awk '{print $22}' "/proc/$PID/stat" 2>/dev/null || echo 0)
STATE="$ROOT/state/${PID}-${START}"
mkdir -p "$STATE" 2>/dev/null || exit 0

info=$(jcmd_run - GC.heap_info) || exit 0
read -r total used < <(printf '%s\n' "$info" \
  | sed -n 's/.*total \([0-9][0-9]*\)K, used \([0-9][0-9]*\)K.*/\1 \2/p' | head -n 1)
[ -n "${used:-}" ] && [ "${total:-0}" -gt 0 ] || { log "cannot parse GC.heap_info"; exit 0; }

pct=$((used * 100 / total))
stamp=$(date -u +%Y%m%dT%H%M%SZ)
free_mb=$(df -Pm "$ROOT" 2>/dev/null | awk 'NR==2{print $4}')
free_mb=${free_mb:-0}

csv="$ROOT/heap.csv"
[ -s "$csv" ] || printf 'ts_utc,pid,used_mib,total_mib,used_pct\n' > "$csv"
printf '%s,%s,%s,%s,%s\n' "$stamp" "$PID" "$((used / 1024))" "$((total / 1024))" "$pct" >> "$csv"
log "used ${pct}% ($((used / 1024)) MiB / $((total / 1024)) MiB) pid=$PID free=${free_mb}MiB"

# --- baseline: only worth taking while the heap is still small -----------------
if [ ! -e "$STATE/base" ] && [ "$pct" -lt 50 ]; then
  if jcmd_run "$ROOT/histogram-$stamp-base.txt" GC.class_histogram; then
    : > "$STATE/base"
  fi
fi

# --- >=70%: thread dump + cheap counters (ssh sessions test the Ganymed theory) -
if [ "$pct" -ge "$THR_PCT" ] && [ ! -e "$STATE/threads" ]; then
  threads="$ROOT/threads-$stamp.txt"
  if jcmd_run "$threads" Thread.print; then
    # grep -c prints "0" and exits 1 on no match: capture stdout only, never "|| echo 0".
    connect_threads=$(grep -c 'Connect thread' "$threads" 2>/dev/null)
    timer_threads=$(grep -c 'jenkins.util.Timer' "$threads" 2>/dev/null)
    {
      printf 'captured=%s\n' "$stamp"
      printf 'heap_used_pct=%s\n' "$pct"
      printf 'ssh_conn_established=%s\n' "$(ss -Htn state established '( sport = :22 or dport = :22 )' 2>/dev/null | wc -l)"
      printf 'tcp_conn_total=%s\n' "$(ss -Htn 2>/dev/null | wc -l)"
      printf 'threads=%s\n' "$(ls "/proc/$PID/task" 2>/dev/null | wc -l)"
      printf 'fds=%s\n' "$(ls "/proc/$PID/fd" 2>/dev/null | wc -l)"
      printf 'rss_kb=%s\n' "$(awk '/^VmRSS/{print $2}' "/proc/$PID/status" 2>/dev/null)"
      printf 'connect_thread_count=%s\n' "${connect_threads:-0}"
      printf 'timer_thread_count=%s\n' "${timer_threads:-0}"
    } > "$ROOT/conns-$stamp.txt"
    : > "$STATE/threads"
  fi
fi

# --- >=80%: the histogram that matters; diff it against the baseline ------------
# This forces one full GC, which is itself risky on an almost-full heap: never
# run it above HIST_MAX (a GC at 95% can throw OOM and, with ExitOnOutOfMemoryError,
# take the controller down). The JFR dump covers that case instead.
if [ "$pct" -ge "$HIST_PCT" ] && [ "$pct" -lt "$HIST_MAX" ] && [ ! -e "$STATE/histogram" ]; then
  if jcmd_run "$ROOT/histogram-$stamp-${pct}pct.txt" GC.class_histogram; then
    : > "$STATE/histogram"
  fi
fi

# --- >=88%: dump the flight recording (bounded, includes path-to-GC-roots) -----
if [ "$pct" -ge "$JFR_PCT" ] && [ ! -e "$STATE/jfr" ]; then
  if ! jcmd_run - JFR.check | grep -q "name=$JFR_NAME"; then
    jcmd_run - JFR.start name="$JFR_NAME" settings=default disk=true \
      maxsize=256m maxage=4h path-to-gc-roots=true >/dev/null
  fi
  if jcmd_run - JFR.dump name="$JFR_NAME" filename="$ROOT/jfr-$stamp.jfr" >/dev/null; then
    : > "$STATE/jfr"
    log "JFR dumped to $ROOT/jfr-$stamp.jfr"
  fi
fi

# --- optional: capture while alive instead of via the OOM dump ------------------
if [ "$DUMP_PCT" -gt 0 ] && [ "$pct" -ge "$DUMP_PCT" ] && [ ! -e "$STATE/dump" ]; then
  if [ "$free_mb" -lt "$MIN_FREE_MB" ]; then
    log "refusing heap dump: ${free_mb}MiB free < ${MIN_FREE_MB}MiB"
  else
    out="$ROOT/heap-$stamp.hprof"
    if jcmd_run - GC.heap_dump -gz=1 "$out.gz" >/dev/null; then
      log "gzip heap dump written to $out.gz"
      : > "$STATE/dump"
    elif jcmd_run - GC.heap_dump "$out" >/dev/null; then
      # Foreground: a backgrounded gzip would die with this oneshot unit and
      # leave the dump uncompressed, which is the bug this script exists to fix.
      log "heap dump written to $out, compressing"
      if compress_file "$out"; then
        log "compressed to $out.gz"
      fi
      : > "$STATE/dump"
    else
      log "heap dump failed (not armed or command rejected)"
    fi
  fi
fi

# --- retention by count -------------------------------------------------------
# Heap dumps are pruned by maintain_evidence() so there is a single policy.
ls -1t "$ROOT"/histogram-* 2>/dev/null | tail -n +$((KEEP_SMALL + 1)) | xargs -r rm -f 2>/dev/null
ls -1t "$ROOT"/threads-* 2>/dev/null | tail -n +$((KEEP_SMALL + 1)) | xargs -r rm -f 2>/dev/null
ls -1t "$ROOT"/conns-* 2>/dev/null | tail -n +$((KEEP_SMALL + 1)) | xargs -r rm -f 2>/dev/null
ls -1t "$ROOT"/jfr-*.jfr 2>/dev/null | tail -n +$((KEEP_JFR + 1)) | xargs -r rm -f 2>/dev/null
find "$ROOT/state" -mindepth 1 -maxdepth 1 -type d -mtime +2 -exec rm -rf {} + 2>/dev/null

exit 0
