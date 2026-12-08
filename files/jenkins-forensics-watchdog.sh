#!/bin/bash
# Restart the Jenkins controller when its JVM is frozen but still alive.
#
# A wedged JVM - a VM operation that deadlocked, a safepoint that is never
# reached - produces no OutOfMemoryError, no exit status and no log line. The
# unit still reports "active (running)", Restart= never fires, and the
# controller serves nothing while looking healthy. That is exactly how the
# Illinois controller stayed dead from 2026-12-04 to 2026-12-08: GC log, JFR
# repository and jcmd attach all stopped within ten seconds, no CPU was burnt,
# and nothing noticed for four days.
#
# A frozen JVM cannot finish a build either, so a restart cannot make things
# worse - but it is still gated on two independent signals so a slow start or a
# long pause is never mistaken for a freeze:
#
#   * the unit has been up for at least WATCHDOG_GRACE seconds, and
#   * the HTTP port does not answer AND jcmd cannot reach the JVM.
#
# One failed probe proves nothing (a full GC can hold the port for seconds), so
# it takes WATCHDOG_FAILURES consecutive frozen probes, WATCHDOG_INTERVAL
# apart, before the restart.
set -u
export LC_ALL=C

[ -r /etc/jenkins-forensics.conf ] && . /etc/jenkins-forensics.conf

URL=${WATCHDOG_URL:-http://127.0.0.1:8080/login}
PROBE_TIMEOUT=${WATCHDOG_TIMEOUT:-10}
MAX=${WATCHDOG_FAILURES:-3}
GRACE=${WATCHDOG_GRACE:-900}
STATE=${WATCHDOG_STATE:-/var/lib/jenkins-forensics}
FAIL="$STATE/watchdog.failures"

log() { printf 'jenkins-forensics-watchdog: %s\n' "$*" >&2; }

mkdir -p "$STATE" 2>/dev/null || exit 0

PID=$(systemctl show -p MainPID --value jenkins 2>/dev/null || true)
case "${PID:-0}" in '' | 0)
  # The unit is down: systemd's own Restart= owns that case.
  : > "$FAIL" 2>/dev/null
  exit 0
  ;;
esac
[ -d "/proc/$PID" ] || { : > "$FAIL" 2>/dev/null; exit 0; }

# Grace window: never judge a JVM that just started. $22 of /proc/<pid>/stat is
# the start time in clock ticks since boot.
CLK=$(getconf CLK_TCK 2>/dev/null || echo 100)
START_TICKS=$(awk '{print $22}' "/proc/$PID/stat" 2>/dev/null || echo 0)
UPTIME_S=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
AGE=$(( UPTIME_S - START_TICKS / CLK ))
if [ "$AGE" -lt "$GRACE" ]; then
  log "pid $PID is ${AGE}s old, inside the ${GRACE}s grace window"
  exit 0
fi

CODE=$(curl -sS -o /dev/null -m "$PROBE_TIMEOUT" -w '%{http_code}' "$URL" 2>/dev/null) || CODE=000
if [ "$CODE" != 000 ]; then
  if [ -s "$FAIL" ]; then log "pid $PID answers $CODE again, counter cleared"; fi
  : > "$FAIL" 2>/dev/null
  exit 0
fi

# The port is silent. If jcmd still reaches the JVM it is alive - a slow start,
# a long GC, a thread dump in progress - and this is not a freeze.
if command -v jcmd >/dev/null 2>&1 && timeout 20 jcmd "$PID" GC.heap_info >/dev/null 2>&1; then
  log "no HTTP answer yet, but jcmd reached pid $PID: not frozen"
  exit 0
fi

N=$(cat "$FAIL" 2>/dev/null || echo 0)
case "$N" in '' | *[!0-9]*) N=0 ;; esac
N=$(( N + 1 ))
printf '%s\n' "$N" > "$FAIL" 2>/dev/null
log "pid $PID is frozen: nothing on $URL and no answer from jcmd (${N}/${MAX})"

if [ "$N" -ge "$MAX" ]; then
  log "restarting jenkins after ${N} consecutive frozen probes"
  : > "$FAIL" 2>/dev/null
  systemctl restart jenkins || log "systemctl restart jenkins failed"
fi

exit 0
