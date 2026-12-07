#!/bin/sh
# Phase 1: Remote TCP backend + Port scan smoke tests
set -eu

fail=0
scriptDir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
nmapScript="${scriptDir}/../nmapAutomator.sh"
work="$(mktemp -d)"
cleanup() { rm -rf "${work}"; }
trap cleanup EXIT

assert_ok() {
        name="$1"
        if [ "$2" -eq 0 ]; then
                printf 'ok - %s\n' "${name}"
        else
                printf 'not ok - %s\n' "${name}"
                fail=1
        fi
}

[ -f "${nmapScript}" ]
assert_ok "nmapAutomator.sh present" $?

grep -q 'detectTcpBackend()' "${nmapScript}"
assert_ok "detectTcpBackend defined" $?

grep -q 'tcpProbe()' "${nmapScript}"
assert_ok "tcpProbe defined" $?

grep -q 'remotePortScan()' "${nmapScript}"
assert_ok "remotePortScan defined" $?

grep -q 'remoteNetworkTcpScan()' "${nmapScript}"
assert_ok "remoteNetworkTcpScan defined" $?

grep -q 'falling back to nmap' "${nmapScript}"
assert_ok "documents nmap fallback when no TCP backend" $?

grep -q 'ncStderrIsUsageError' "${nmapScript}"
assert_ok "rejects nc usage errors before accepting backend" $?

grep -q 'TCP_NC_MODE' "${nmapScript}"
assert_ok "supports nc connect mode without -z" $?

grep -q 'subnet.*urlIP\|urlIP.*subnet' "${nmapScript}"
assert_ok "derives subnet from urlIP" $?

# Live smoke: Remote Port scan against localhost
outdir="${work}/out"
mkdir -p "${outdir}"
cd "${outdir}"
set +e
sh "${nmapScript}" -H 127.0.0.1 -t Port -r >"${work}/run.log" 2>&1
rc=$?
set -e
assert_ok "remote Port scan exits 0" "${rc}"

if grep -Eq 'Remote TCP backend: (nc|bash)' "${work}/run.log"; then
        assert_ok "header reports TCP backend" 0
else
        # Fallback path is also acceptable if nmap appeared
        if grep -q 'falling back to nmap' "${work}/run.log"; then
                assert_ok "header reports TCP backend or nmap fallback" 0
        else
                assert_ok "header reports TCP backend or nmap fallback" 1
                tail -n 30 "${work}/run.log" || true
        fi
fi

portFile="127.0.0.1/nmap/Port_127.0.0.1.nmap"
if [ -f "${portFile}" ]; then
        assert_ok "writes Port nmap output file" 0
        grep -q 'PORT STATE SERVICE' "${portFile}"
        assert_ok "Port file has header" $?
else
        assert_ok "writes Port nmap output file" 1
fi

# Closed-port probe speed check via scripted nc/bash (mirrors production backends)
closed_rc=0
if type nc >/dev/null 2>&1; then
        nc -z -w 1 127.0.0.1 1 >/dev/null 2>&1 || closed_rc=$?
        if [ "${closed_rc}" -eq 1 ]; then
                assert_ok "nc closed-port probe returns refused" 0
        else
                assert_ok "nc closed-port probe returns refused (got ${closed_rc})" 1
        fi
elif type timeout >/dev/null 2>&1 && type bash >/dev/null 2>&1; then
        timeout 1 bash -c 'echo >/dev/tcp/127.0.0.1/1' >/dev/null 2>&1 || closed_rc=$?
        if [ "${closed_rc}" -eq 1 ] || [ "${closed_rc}" -eq 124 ]; then
                assert_ok "bash /dev/tcp closed-port probe fails quickly" 0
        else
                assert_ok "bash /dev/tcp closed-port probe fails quickly (got ${closed_rc})" 1
        fi
else
        printf 'ok - # skip no local TCP backend for unit probe\n'
fi

if [ "${fail}" -ne 0 ]; then
        printf '\nphase1 remote tcp checks failed\n'
        tail -n 50 "${work}/run.log" 2>/dev/null || true
        exit 1
fi

printf '\nphase1 remote tcp checks passed\n'
exit 0
