#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

umask 077
ulimit -c 0
export TSS2_LOG=all+none

dir=$(mktemp -d /tmp/platformd-key.XXXXXXXX)
pids=
cleanup() {
        for pid in $pids; do
                kill -KILL "$pid" 2>/dev/null || :
                wait "$pid" 2>/dev/null || :
        done
        rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for i in 1 2; do
        mkdir "$dir/$i"
        socket=$dir/$i/tpm
        head -c 32 /dev/urandom | "$1" socket --tpm2 \
                --log file=/dev/null,level=0 \
                --key fd=0,mode=aes-256-cbc,format=binary \
                --tpmstate "dir=$dir/$i,mode=0600" \
                --ctrl "type=unixio,path=$socket.ctrl,mode=0600" \
                --server "type=unixio,path=$socket,mode=0600" \
                --flags not-need-init,startup-clear &
        pid=$!
        pids="$pids $pid"
        n=0
        until [ -S "$socket" ] && [ -S "$socket.ctrl" ]; do
                kill -0 "$pid"
                n=$((n + 1))
                [ "$n" -lt 200 ] || exit 1
                sleep 0.01
        done
done

"$2" "$dir/1/tpm" "${3:-$dir/2/tpm}" "$dir"
