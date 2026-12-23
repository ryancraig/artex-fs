#!/bin/sh
# Lantern supervisor startup script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                            Run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >lantern.log 2>&1 &  Run in the background
#   ./start.sh -addr :9000                Extra arguments are passed through to lantern
#
# Runs lantern and decides from the exit code whether to restart:
#   0      User stopped normally  -> exit the loop
#   75     Program requested restart -> rerun immediately (e.g. staged backup restore)
#   other  Crash                  -> back off and rerun (1->2->4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./lantern
[ -x "$BIN" ] || { echo "[lantern] executable not found: $BIN" >&2; exit 1; }

RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

# Forward the stop signal to lantern itself (required under Docker PID 1).
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

wait_for_child() {
	if [ "$stopping" -eq 1 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0
}

delay=1
while [ "$stopping" -eq 0 ]; do
	"$BIN" "$@" &
	child=$!

	wait_for_child

	if [ "$stopping" -eq 1 ]; then
		echo "[lantern] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[lantern] exited normally"
			exit 0
			;;
		"$RESTART_CODE")
			echo "[lantern] restart requested (applying staged restore)..."
			delay=1
			;;
		*)
			echo "[lantern] exited abnormally (code=$code), restarting in ${delay}s" >&2
			sleep "$delay" &
			child=$!
			wait_for_child
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
echo "[lantern] stopped"
exit 0
