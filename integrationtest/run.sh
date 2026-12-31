#!/bin/sh
# Orisium integration test harness.
#
# Layout:
#   integrationtest/src, orisign, orisium-libs, Makefile, obj, orisium  build copy
#   integrationtest/<node>/                                cwd of one instance
#
# `run.sh build` compiles the copy at integrationtest/ root. `run.sh up`
# copies the binary into each named node folder and starts it from that
# folder, so ./nodekeys, ./database, ./dataab, and logs/ stay isolated
# per node. Node names come from the command line, so the number of nodes
# is decided per run.
#
# Optional arguments for a node are read from <node>/args, one argument
# per line (for example --port and --bootstrap once the binary supports
# them). Without an args file the node starts with no extra arguments.
#
# Prerequisites: rsync, GNU make (gmake on BSD), clang or CC=..., setsid.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH= cd -- "$ROOT/.." && pwd)
BIN="$ROOT/orisium"
NODES_FILE="$ROOT/nodes"
JOBS_DEFAULT=4

usage() {
    cat <<'EOF'
Usage: integrationtest/run.sh <command> [node...]

Commands:
  build              Sync src, orisign, orisium-libs, and Makefile; compile orisium
  up [node...]       Copy the binary, then start nodes (default: nodes file)
  stop [node...]     Stop nodes (default: nodes file)
  status [node...]   Show PID and liveness for nodes
  logs [node...]     Show console.log for nodes (default: nodes file)
  list               List node names from the nodes file
  clean --force [node...]  Stop and delete node folders
EOF
}

die() {
    printf '%s\n' "error: $*" >&2
    exit 1
}

make_command() {
    if [ -n "${MAKE:-}" ]; then
        printf '%s\n' "$MAKE"
    elif command -v gmake >/dev/null 2>&1; then
        printf '%s\n' gmake
    else
        printf '%s\n' make
    fi
}

check_node() {
    case "$1" in
        ""|*/*|.*|src|orisign|orisium-libs|obj|Makefile|orisium|nodes|run.sh)
            die "invalid or reserved node name: $1"
            ;;
    esac
}

node_list() {
    if [ "$#" -gt 0 ]; then
        printf '%s\n' "$@"
    elif [ -f "$NODES_FILE" ]; then
        cat "$NODES_FILE"
    else
        die "no nodes; use: $0 up <node...>"
    fi
}

build() {
    command -v rsync >/dev/null 2>&1 || die "rsync is required"
    makecmd=$(make_command)
    command -v "$makecmd" >/dev/null 2>&1 || die "$makecmd is required"
    mkdir -p "$ROOT/src" "$ROOT/orisign" "$ROOT/orisium-libs" "$ROOT/obj"
    rsync -a --delete --exclude .git "$REPO/src/" "$ROOT/src/"
    rsync -a --exclude .git "$REPO/orisign/" "$ROOT/orisign/"
    rsync -a --exclude .git "$REPO/orisium-libs/" "$ROOT/orisium-libs/"
    cp "$REPO/Makefile" "$ROOT/Makefile"
    [ -f "$ROOT/orisign/Makefile" ] || \
        die "orisign/ is empty; run: git submodule update --init --recursive"
    # Linux tidak menyediakan <sys/endian.h>, sedangkan beberapa header sumber
    # memasukkannya tanpa syarat. Shim ini hanya ada di salinan build.
    mkdir -p "$ROOT/src/include/sys"
    cat > "$ROOT/src/include/sys/endian.h" <<'EOF'
#ifndef ORISIUM_COMPAT_SYS_ENDIAN_H
#define ORISIUM_COMPAT_SYS_ENDIAN_H
#if defined(__linux__)
#include <endian.h>
#else
#include_next <sys/endian.h>
#endif
#endif
EOF
    "$makecmd" -C "$ROOT" orisium CC="${CC:-clang}" -j"${JOBS:-$JOBS_DEFAULT}"
}

start_nodes() {
    for node in "$@"; do check_node "$node"; done
    if [ "$#" -gt 0 ]; then
        printf '%s\n' "$@" > "$NODES_FILE"
    fi
    nodes=$(node_list "$@")
    [ -x "$BIN" ] || die "missing $BIN; run: $0 build"
    stop_nodes "$nodes"
    for node in $nodes; do
        check_node "$node"
        dir="$ROOT/$node"
        mkdir -p "$dir"
        cp "$BIN" "$dir/orisium"
        (
            cd "$dir"
            set --
            if [ -f args ]; then
                while IFS= read -r arg; do
                    [ -n "$arg" ] && set -- "$@" "$arg"
                done < args
            fi
            if command -v setsid >/dev/null 2>&1; then
                if command -v stdbuf >/dev/null 2>&1; then
                    setsid stdbuf -oL -eL ./orisium "$@" >console.log 2>&1 &
                else
                    setsid ./orisium "$@" >console.log 2>&1 &
                fi
            elif command -v stdbuf >/dev/null 2>&1; then
                stdbuf -oL -eL ./orisium "$@" >console.log 2>&1 &
            else
                ./orisium "$@" >console.log 2>&1 &
            fi
            echo $! >pid
        )
    done
}

stop_nodes() {
    nodes=$(node_list "$@")
    for node in $nodes; do
        check_node "$node"
        file="$ROOT/$node/pid"
        [ -f "$file" ] || continue
        pid=$(cat "$file")
        kill -TERM -- "-$pid" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 1
    for node in $nodes; do
        file="$ROOT/$node/pid"
        [ -f "$file" ] || continue
        pid=$(cat "$file")
        kill -KILL -- "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
        rm -f "$file"
    done
}

status_nodes() {
    nodes=$(node_list "$@")
    for node in $nodes; do
        check_node "$node"
        if [ -f "$ROOT/$node/pid" ]; then
            pid=$(cat "$ROOT/$node/pid")
            if kill -0 "$pid" 2>/dev/null; then
                printf '%s pid=%s alive\n' "$node" "$pid"
            else
                printf '%s pid=%s dead\n' "$node" "$pid"
            fi
        else
            printf '%s not running\n' "$node"
        fi
    done
}

show_logs() {
    nodes=$(node_list "$@")
    lines=${LINES:-100}
    for node in $nodes; do
        check_node "$node"
        printf '===== %s =====\n' "$node"
        if [ -f "$ROOT/$node/console.log" ]; then
            tail -n "$lines" "$ROOT/$node/console.log"
        else
            printf 'no console.log\n'
        fi
    done
}

clean_nodes() {
    [ "${1:-}" = "--force" ] || die "use: $0 clean --force (deletes node keys and data)"
    shift
    nodes=$(node_list "$@")
    stop_nodes "$nodes"
    for node in $nodes; do
        check_node "$node"
        rm -rf "$ROOT/$node"
    done
    if [ "$#" -eq 0 ]; then
        rm -f "$NODES_FILE"
    fi
}

cmd=${1:-}
if [ -z "$cmd" ]; then
    usage
    exit 1
fi
shift

case "$cmd" in
    build) build ;;
    up) start_nodes "$@" ;;
    stop) stop_nodes "$@" ;;
    status) status_nodes "$@" ;;
    logs) show_logs "$@" ;;
    list)
        if [ -f "$NODES_FILE" ]; then
            cat "$NODES_FILE"
        fi
        ;;
    clean) clean_nodes "$@" ;;
    *) usage; exit 1 ;;
esac
