# Sourced by build.sh and tested by test_retry.py. Not run on its own.
#
# retry_on_transfer_failure ATTEMPTS DELAY_SECONDS COMMAND...
#
# Runs COMMAND, shows its output, and runs it again, at most ATTEMPTS times in all, only when
# it failed and its output names a failed network transfer (a Maven Central fetch that reset,
# timed out or answered 5xx). Any other failure, a compile error or a failing test, ends the
# loop at once with the command's own status, so a real defect is never run three times. When
# every attempt hit a transfer failure the last status is returned after a RETRY_EXHAUSTED line.

TRANSFER_FAILURE_RE='Could not transfer artifact|Transfer failed|Connection reset|Read timed out|Connect timed out|Connection timed out|Premature end of Content-Length|Unexpected end of file from server|Remote host terminated the handshake|Software caused connection abort|status code: 5[0-9][0-9]|Server returned HTTP response code: 5[0-9][0-9]'

retry_on_transfer_failure() {
  local attempts=$1 delay=$2 attempt=1 rc log
  shift 2
  log=$(mktemp) || return 1
  while :; do
    if "$@" > "$log" 2>&1; then
      rc=0
    else
      rc=$?
    fi
    cat "$log"
    if [ "$rc" = 0 ]; then
      rm -f "$log"
      return 0
    fi
    if ! grep -Eq "$TRANSFER_FAILURE_RE" "$log"; then
      rm -f "$log"
      return "$rc"
    fi
    if [ "$attempt" -ge "$attempts" ]; then
      echo "RETRY_EXHAUSTED the command failed on a network transfer in all $attempts attempts (last status $rc)" >&2
      rm -f "$log"
      return "$rc"
    fi
    echo "RETRY attempt $attempt of $attempts failed on a network transfer (status $rc); trying again in ${delay}s" >&2
    sleep "$delay"
    attempt=$((attempt + 1))
  done
}
