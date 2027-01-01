#!/bin/sh
# Lightweight checks for Phase 0 parsing / matching helpers (no nmap required).
# Progress/LDAP cases document the awk/grep contracts used in nmapAutomator.sh;
# the UDP check reads the production script file directly.
set -eu

fail=0

assert_eq() {
        name="$1"
        expected="$2"
        actual="$3"
        if [ "${expected}" = "${actual}" ]; then
                printf 'ok - %s\n' "${name}"
        else
                printf 'not ok - %s\n  expected: %s\n  actual:   %s\n' "${name}" "${expected}" "${actual}"
                fail=1
        fi
}

# Progress-stat parsing (same awk as nmapProgressBar)
statsLines='Stats: 0:00:05 elapsed; 0 hosts completed (1 up), 1 undergoing SYN Stealth Scan
SYN Stealth Scan Timing: About 12.34% done; ETC: 12:00 (0:00:40 remaining)'

scanType="$(printf '%s\n' "${statsLines}" | awk '/undergoing/ { sub(/.*undergoing /, ""); sub(/ Scan.*/, ""); print; exit }')"
percent="$(printf '%s\n' "${statsLines}" | awk '/% done/ { sub(/.*About /, ""); sub(/\..*% done.*/, ""); print; exit }')"
elapsed="$(printf '%s\n' "${statsLines}" | awk '/elapsed/ { sub(/.*Stats: /, ""); sub(/ elapsed.*/, ""); print; exit }')"
remaining="$(printf '%s\n' "${statsLines}" | awk '/remaining/ { sub(/.*\(/, ""); sub(/ remaining.*/, ""); print; exit }')"

assert_eq "scanType" "SYN Stealth" "${scanType}"
assert_eq "percent" "12" "${percent}"
assert_eq "elapsed" "0:00:05" "${elapsed}"
assert_eq "remaining" "0:00:40" "${remaining}"

# LDAP port match must not fire on RDP 3389 alone
rdpOnly='3389/tcp open  ms-wbt-server'
if echo "${rdpOnly}" | grep -E '(^|[^0-9])(389|636)/tcp' >/dev/null; then
        printf 'not ok - ldap must not match 3389 alone\n'
        fail=1
else
        printf 'ok - ldap must not match 3389 alone\n'
fi

ldapLine='389/tcp open  ldap'
if echo "${ldapLine}" | grep -E '(^|[^0-9])(389|636)/tcp' >/dev/null; then
        printf 'ok - ldap matches 389/tcp\n'
else
        printf 'not ok - ldap matches 389/tcp\n'
        fail=1
fi

# progressBar fill length uses POSIX arithmetic (no ternary)
width=50
percentVal=40
filledLen=$((percentVal / 2))
assert_eq "narrow filledLen" "20" "${filledLen}"

width=100
filledLen="${percentVal}"
assert_eq "wide filledLen" "40" "${filledLen}"

# UDP command line should not duplicate --open (grep script source)
# Resolve relative to this test file so `sh tests/phase0_helpers.sh` from repo root works
scriptDir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
nmapScript="${scriptDir}/../nmapAutomator.sh"
if [ ! -f "${nmapScript}" ]; then
        printf 'not ok - cannot find nmapAutomator.sh at %s\n' "${nmapScript}"
        fail=1
else
        udpLine="$(grep 'sU --max-retries' "${nmapScript}")"
        case "${udpLine}" in
        *"--open --open"*)
                printf 'not ok - UDP command must not duplicate --open\n'
                fail=1
                ;;
        "")
                printf 'not ok - UDP scan command not found in nmapAutomator.sh\n'
                fail=1
                ;;
        *)
                printf 'ok - UDP command must not duplicate --open\n'
                ;;
        esac

        # Documented type UDP must reach UDPScan; [Uu]dp alone does not match UDP
        if grep -q 'UDP | \[Uu\]dp) UDPScan' "${nmapScript}"; then
                printf 'ok - main dispatches documented -t UDP\n'
        else
                printf 'not ok - main dispatches documented -t UDP\n'
                fail=1
        fi
fi

if [ "${fail}" -ne 0 ]; then
        printf '\nphase0 helper checks failed\n'
        exit 1
fi

printf '\nphase0 helper checks passed\n'
exit 0
