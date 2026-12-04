#!/bin/sh
# Starts, stops, or restarts snapshot builds as HTTP servers in the background,
# one per snapshot and port, logging to snapshots/<platform>/logs/<name>.log.
#
# Usage: scripts/serve-http.sh start|stop|restart|status <name>=<port>...
#   name  snapshot name, e.g. legacy for mcp-test-server-legacy
#
# Example:
#   scripts/serve-http.sh restart legacy=3001 rmcp-3.12.0=3002
set -eu

if [ "$#" -lt 2 ]; then
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
fi

action="$1"
shift

repo_root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
platform="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
snapshot_dir="$repo_root/snapshots/$platform"
log_dir="$snapshot_dir/logs"
mkdir -p "$log_dir"

stop() {
    pid_file="$log_dir/$1.pid"
    if [ -f "$pid_file" ]; then
        kill "$(cat "$pid_file")" 2>/dev/null || true
        rm -f "$pid_file"
    fi
}

start() {
    name="$1"
    port="$2"
    binary="$snapshot_dir/mcp-test-server-$name"
    if [ ! -x "$binary" ]; then
        echo "missing snapshot $binary (run scripts/snapshot.sh first)" >&2
        exit 1
    fi
    nohup "$binary" --transport http --port "$port" >"$log_dir/$name.log" 2>&1 </dev/null &
    echo "$!" >"$log_dir/$name.pid"
    echo "$name: http://localhost:$port (pid $!, log $log_dir/$name.log)"
}

status() {
    pid_file="$log_dir/$1.pid"
    if [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
        echo "$1: running (pid $(cat "$pid_file"))"
    else
        echo "$1: stopped"
    fi
}

for server in "$@"; do
    name="${server%%=*}"
    port="${server#*=}"
    case "$action" in
        start) start "$name" "$port" ;;
        stop) stop "$name" ;;
        restart) stop "$name"; start "$name" "$port" ;;
        status) status "$name" ;;
        *) echo "unknown action $action" >&2; exit 1 ;;
    esac
done
