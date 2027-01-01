#!/bin/sh
# Phase 1.2/1.4: Remote Full TCP scan + recon-from-ports smoke tests
set -eu

fail=0
scriptDir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
nmapScript="${scriptDir}/../nmapAutomator.sh"
work="$(mktemp -d)"
listenerPids=""
cleanup() {
        for pid in ${listenerPids}; do
                kill "${pid}" 2>/dev/null || true
                wait "${pid}" 2>/dev/null || true
        done
        rm -rf "${work}"
}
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

grep -q 'remoteFullScan()' "${nmapScript}"
assert_ok "remoteFullScan defined" $?

grep -q 'Remote Full Scan uses TCP connect probes' "${nmapScript}"
assert_ok "fullScan remote path uses TCP probes" $?

grep -q 'UDP Scan needs nmap/raw sockets' "${nmapScript}"
assert_ok "UDP remote limitation is explicit" $?

grep -q 'remoteReconFileFromPorts()' "${nmapScript}"
assert_ok "remote recon can infer services from ports" $?

start_listener() {
        listenPort="$1"
        if type nc >/dev/null 2>&1; then
                while true; do nc -l -p "${listenPort}" -w 1 >/dev/null 2>&1 || nc -l "${listenPort}" >/dev/null 2>&1 || true; done &
                listenerPids="${listenerPids} $!"
        elif type python3 >/dev/null 2>&1; then
                python3 - "${listenPort}" <<'PY' &
import socket, sys, time
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(5)
while True:
    try:
        c, _ = s.accept()
        c.close()
    except Exception:
        time.sleep(0.05)
PY
                listenerPids="${listenerPids} $!"
        else
                return 1
        fi
        return 0
}

outdir="${work}/out"
mkdir -p "${outdir}"
cd "${outdir}"

commonPort=8080
highPort=54321
haveListeners=0
if start_listener "${commonPort}" && start_listener "${highPort}"; then
        haveListeners=1
        sleep 0.4
else
        printf 'ok - # skip listener-backed discovery (no nc/python3)\n'
fi

set +e
sh "${nmapScript}" -H 127.0.0.1 -t Port -r >"${work}/port.log" 2>&1
portRc=$?
set -e
assert_ok "remote Port scan exits 0" "${portRc}"

portFile="127.0.0.1/nmap/Port_127.0.0.1.nmap"
if [ -f "${portFile}" ]; then
        assert_ok "Port scan wrote output" 0
        if [ "${haveListeners}" -eq 1 ]; then
                grep -E "^${commonPort}/tcp[[:space:]]+open" "${portFile}" >/dev/null
                assert_ok "Port scan finds common listener ${commonPort}" $?
                if grep -E "^${highPort}/tcp[[:space:]]+open" "${portFile}" >/dev/null; then
                        assert_ok "Port scan does not treat high port ${highPort} as common" 1
                else
                        assert_ok "Port scan does not treat high port ${highPort} as common" 0
                fi
        fi
else
        assert_ok "Port scan wrote output" 1
fi

set +e
sh "${nmapScript}" -H 127.0.0.1 -t Full -r >"${work}/full.log" 2>&1
fullRc=$?
set -e
assert_ok "remote Full scan exits 0" "${fullRc}"

if grep -q 'Reusing Port scan results' "${work}/full.log"; then
        assert_ok "Full scan reuses existing Port results" 0
else
        assert_ok "Full scan reuses existing Port results" 1
        tail -n 40 "${work}/full.log" || true
fi

fullFile="127.0.0.1/nmap/Full_127.0.0.1.nmap"
if [ -f "${fullFile}" ]; then
        assert_ok "Full scan wrote output" 0
        grep -q 'PORT STATE SERVICE' "${fullFile}"
        assert_ok "Full file has header" $?
        if [ "${haveListeners}" -eq 1 ]; then
                grep -E "^${commonPort}/tcp[[:space:]]+open" "${fullFile}" >/dev/null
                assert_ok "Full scan keeps open common port ${commonPort}" $?
                grep -E "^${highPort}/tcp[[:space:]]+open" "${fullFile}" >/dev/null
                assert_ok "Full scan discovers high port ${highPort}" $?
        fi
else
        assert_ok "Full scan wrote output" 1
        tail -n 40 "${work}/full.log" || true
fi

# Second Full run should reuse the completed output instead of rescanning
set +e
sh "${nmapScript}" -H 127.0.0.1 -t Full -r >"${work}/full-reuse.log" 2>&1
reuseRc=$?
set -e
assert_ok "second remote Full scan exits 0" "${reuseRc}"
grep -q 'Reusing existing Full scan results' "${work}/full-reuse.log"
assert_ok "second Full scan reuses completed output" $?

# Non-TTY recon prints recommendations, then runs only installed tools
set +e
sh "${nmapScript}" -H 127.0.0.1 -t Recon -r >"${work}/recon.log" 2>&1
reconRc=$?
set -e
assert_ok "remote Recon exits 0" "${reconRc}"
grep -q 'Recon Recommendations' "${work}/recon.log"
assert_ok "remote Recon prints recommendations" $?

if [ "${haveListeners}" -eq 1 ]; then
        if grep -q 'Web Servers Recon:' "${work}/recon.log" && grep -q "nikto -host \"http://127.0.0.1:${commonPort}\"" "${work}/recon.log"; then
                assert_ok "remote Recon recommends web tools from port ${commonPort}" 0
        else
                assert_ok "remote Recon recommends web tools from port ${commonPort}" 1
                tail -n 50 "${work}/recon.log" || true
        fi
        if grep -q 'nmap -Pn' "${work}/recon.log"; then
                assert_ok "remote Recon skips nmap NSE recommendations" 1
        else
                assert_ok "remote Recon skips nmap NSE recommendations" 0
        fi
fi

# -t UDP is the documented spelling; main() must dispatch it
set +e
sh "${nmapScript}" -H 127.0.0.1 -t UDP -r >"${work}/udp.log" 2>&1
udpRc=$?
set -e
assert_ok "remote UDP scan exits 0" "${udpRc}"
if grep -q 'Starting UDP Scan' "${work}/udp.log"; then
        assert_ok "documented -t UDP dispatches UDPScan" 0
else
        assert_ok "documented -t UDP dispatches UDPScan" 1
        tail -n 20 "${work}/udp.log" || true
fi
if grep -q 'UDP Scan needs nmap/raw sockets' "${work}/udp.log"; then
        assert_ok "remote UDP explains raw-socket/nmap requirement" 0
else
        assert_ok "remote UDP explains raw-socket/nmap requirement" 1
        tail -n 20 "${work}/udp.log" || true
fi

if [ "${fail}" -ne 0 ]; then
        printf '\nphase1 remote full checks failed\n'
        exit 1
fi

printf '\nphase1 remote full checks passed\n'
exit 0
