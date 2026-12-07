#!/usr/bin/env bash
# ==============================================================================
# run_isolated.sh — Zero-Leak Stage Executor for Public GitHub Actions Runners
#
# Redirects 100% of command stdout & stderr into $RUNNER_TEMP/private.log
# (mode 0600). Public GitHub Actions stdout ONLY prints a validated stage
# identifier, periodic keepalive elapsed seconds, and the numeric exit code.
# ==============================================================================
set +x
set -uo pipefail

usage() {
  printf 'Usage: %s <stage_name> -- <command> [args...]\n' "$0" >&2
  exit 64
}

if [[ $# -lt 3 ]]; then
  usage
fi

STAGE_NAME="$1"
shift

if [[ "$1" != "--" ]]; then
  usage
fi
shift

# Fail-closed validation: prevent tainted strings from ever reaching stdout.
if [[ ! "$STAGE_NAME" =~ ^[a-z0-9_-]{1,48}$ ]]; then
  printf '[STAGE] invalid_stage_name -> exit_code=64\n'
  exit 64
fi

# Reject execution if GitHub Actions debug logging was turned on.
if [[ -n "${RUNNER_DEBUG:-}" || "${ACTIONS_STEP_DEBUG:-}" == "true" || "${ACTIONS_RUNNER_DEBUG:-}" == "true" ]]; then
  printf '[STAGE] %s -> aborted_debug_forbidden (exit_code=78)\n' "$STAGE_NAME"
  exit 78
fi

if [[ -z "${RUNNER_TEMP:-}" ]]; then
  printf '[STAGE] %s -> missing_runner_temp (exit_code=78)\n' "$STAGE_NAME"
  exit 78
fi

umask 077
mkdir -p "$RUNNER_TEMP"
PRIVATE_LOG_FILE="${PRIVATE_LOG_PATH:-$RUNNER_TEMP/private.log}"
touch "$PRIVATE_LOG_FILE"
chmod 600 "$PRIVATE_LOG_FILE"

START_EPOCH="$(date +%s)"
START_ISO="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

printf '[STAGE] %s -> started\n' "$STAGE_NAME"
{
  printf '\n================================================================================\n'
  printf '[PRIVATE-STAGE-START] stage=%s time=%s\n' "$STAGE_NAME" "$START_ISO"
  printf '================================================================================\n'
} >>"$PRIVATE_LOG_FILE"

# Launch target command in background with ALL stdout/stderr routed to private.log.
"$@" >>"$PRIVATE_LOG_FILE" 2>&1 &
CMD_PID=$!

# Emit silent-safe heartbeat every 60s so long native builds (15-30m) never hit
# Runner stdout inactivity timeouts while exposing zero private log lines.
HEARTBEAT_INTERVAL="${ISOLATED_HEARTBEAT_SEC:-60}"
LAST_BEAT="$START_EPOCH"

while kill -0 "$CMD_PID" 2>/dev/null; do
  sleep 2
  NOW_EPOCH="$(date +%s)"
  if (( NOW_EPOCH - LAST_BEAT >= HEARTBEAT_INTERVAL )); then
    ELAPSED="$(( NOW_EPOCH - START_EPOCH ))"
    printf '[STAGE] %s -> running (%ss)\n' "$STAGE_NAME" "$ELAPSED"
    LAST_BEAT="$NOW_EPOCH"
  fi
done

wait "$CMD_PID"
EXIT_CODE=$?

END_EPOCH="$(date +%s)"
END_ISO="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
DURATION="$(( END_EPOCH - START_EPOCH ))"

{
  printf '\n[PRIVATE-STAGE-END] stage=%s time=%s duration=%ss exit_code=%d\n' \
    "$STAGE_NAME" "$END_ISO" "$DURATION" "$EXIT_CODE"
} >>"$PRIVATE_LOG_FILE"

printf '[STAGE] %s -> finished (exit_code=%d, duration=%ss)\n' \
  "$STAGE_NAME" "$EXIT_CODE" "$DURATION"

exit "$EXIT_CODE"
