#!/bin/sh
# Policy benchmarks in the pinned container image (ADR-0009).
#
# Why this exists: M1 criterion 9 compares a no-policy baseline against a
# policy-loaded run. That comparison only means something if both halves run on the
# same CPU budget, the same GOMAXPROCS and the same Go build — so the environment is
# printed in the header and both halves must come from `make bench` in this image.
#
# No number here is a baseline. This script measures; it does not invent a
# no-policy figure (that harness is M1 criterion 9(i) and does not exist yet).
#
#   make bench                        # 4 CPUs (cpuset 0-3), GOMAXPROCS=4
#   make bench BENCH_CPUSET=0-7 BENCH_GOMAXPROCS=8
set -eu

cd "${BENCH_WORKDIR:-/src}"

cpu_quota() {
	if [ -r /sys/fs/cgroup/cpu.max ]; then
		# cgroup v2: "<quota|max> <period>"
		awk '{printf "%s/%s", $1, $2}' /sys/fs/cgroup/cpu.max
	elif [ -r /sys/fs/cgroup/cpu/cpu.cfs_quota_us ]; then
		printf '%s/%s' "$(cat /sys/fs/cgroup/cpu/cpu.cfs_quota_us)" \
			"$(cat /sys/fs/cgroup/cpu/cpu.cfs_period_us)"
	else
		printf 'n/a'
	fi
}

echo "=== aegis-dns benchmark run (container) ==="
echo "date:            $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "repo:            $(pwd)"
echo "go:              $(go version)"
echo "goversion:       $(go env GOVERSION)"
echo "GOMAXPROCS:      ${GOMAXPROCS:-unset (Go default = nproc)}"
echo "nproc:           $(nproc)"
echo "cpu.max:         $(cpu_quota)"
echo "cpuset:          $(cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null || echo n/a)"
echo "kernel:          $(uname -sr)"
echo "GOAMD64:         $(go env GOAMD64)"
echo "hostname:        $(hostname) [container id, not the host]"
echo "==========================================="
echo "note: measurements only — no no-policy baseline is committed yet"
echo "      (M1 criterion 9(i) harness); do not compare these to ADR-0001's"
echo "      historical 98,924 qps figure, which is non-normative."
echo

exec go test ./internal/policy -run '^$' -bench . -benchmem -count=1 "$@"
