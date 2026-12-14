#!/bin/sh
# Refuses a Go toolchain whose runtime lacks the changes this project
# needs. They are on branch tamago-ec2-go1.27.5 of
# github.com/ninjacato/tamago-go:
#
#   - a fix for a crash at the end of a garbage collection ("TamaGo
#     requested more threads than online CPUs"), which the upstream
#     tamago-go 1.26.2 runtime had (not rechecked on 1.27.5);
#   - the hook that lets a busy CPU wake a halted one;
#   - calls to that hook for a goroutine that is running, with which the
#     kernel fetches a CPU back from ring 3. Without them a garbage
#     collection in the kernel waits up to a millisecond for every CPU
#     that runs a service.
#
# The upstream toolchain builds this project without any warning, so the
# check looks at the toolchain's runtime source.
#
# Usage: check-toolchain.sh /path/to/tamago-go/bin/go
set -eu

go=${1:?usage: check-toolchain.sh /path/to/go}

if [ ! -x "$go" ]; then
	echo "error: TAMAGO=$go is not executable." >&2
	echo "       Run 'make toolchain' to build it, or set TAMAGO." >&2
	exit 1
fi

root=$(GOROOT= "$go" env GOROOT)

if grep -qs 'func wakeIdle' "$root/src/runtime/idle_tamago.go" &&
	grep -qs 'wakeIdle(true)' "$root/src/runtime/proc.go"; then
	if grep -qs 'wakeIdle(true)' "$root/src/runtime/preempt.go"; then
		exit 0
	fi
	echo "error: the toolchain at $root is older than this project needs." >&2
	echo "       Its runtime cannot fetch a CPU back from ring 3, so a garbage" >&2
	echo "       collection in the kernel would wait for a service's time slice." >&2
else
	echo "error: the toolchain at $root lacks the tamago-ec2 runtime changes." >&2
	echo "       A build made with it can crash at the end of a garbage collection." >&2
fi

echo "       Run 'make toolchain' to build the right one, or set TAMAGO to a" >&2
echo "       toolchain built from branch tamago-ec2-go1.27.5 of" >&2
echo "       https://github.com/ninjacato/tamago-go." >&2
exit 1
