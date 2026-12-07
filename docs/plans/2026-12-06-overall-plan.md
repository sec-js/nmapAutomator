# nmapAutomator Overall Plan

> **For agentic workers:** Prefer implementing one phase (or one workstream within a phase) per PR. Keep POSIX/`/bin/sh` compatibility and CONTRIBUTING.md coding standards as hard constraints on every change.

**Goal:** Keep `nmapAutomator` a reliable, portable background recon automator: fix known breakage, finish Remote Mode where it is useful, modernize recon recommendations carefully, and add lightweight verification so regressions stop shipping.

**Architecture:** Single POSIX shell entrypoint (`nmapAutomator.sh`) with scan-type dispatch in `main()`, shared helpers for progress/output, and optional Remote Mode when `nmap` is unavailable. Remote TCP scanning uses a detected external probe backend (typically `nc`), not non-POSIX shell features. No rewrite to another language in this plan—preserve lateral-movement / old-Unix portability.

**Tech stack:** POSIX `sh`, `nmap` (optional static binary via `-s`), common recon CLIs (ffuf/gobuster, nikto, enum4linux, etc.), optional future CI with `shellcheck` + dry-run fixtures.

## Global constraints

- Remain 100% POSIX-compatible (`#!/bin/sh`); no bashisms.
- CamelCase for new variables/functions; quote `${vars}`; comment purpose of new blocks ([CONTRIBUTING.md](../../CONTRIBUTING.md)).
- Output files use underscores and include `${HOST}` in the name.
- Reconnaissance only—no exploitation features.
- Prefer reusing patterns in `reconRecommend()` / `runRecon()` when adding tools.

---

## Current state (baseline)

| Area | Status |
|------|--------|
| Local nmap scans (Network, Port, Script, Full, UDP, Vulns, Recon, All) | Implemented |
| Static nmap (`-s`) | Implemented |
| Remote Mode (`-r`) Network (ping path) | Partial |
| Remote Mode Port / Full / UDP / Recon / TCP network | Stubbed (“not implemented yet”) |
| Automated tests / CI | None |
| Last upstream commit on this fork | `c5e15de` (2021-04-10) — identical to `21y4d/master` |
| Open issues on this fork (`sec-js/nmapAutomator`) | None |
| Open issues on upstream (`21y4d/nmapAutomator`) | Several (bugs + features); treat as backlog input |

---

## Phase 0 — Stabilize (highest priority)

Make existing local mode trustworthy on Kali/Parrot **and** macOS/BSD before adding features.

### 0.1 Progress-bar `sed` portability (macOS)

**Problem:** [Upstream #72](https://github.com/21y4d/nmapAutomator/issues/72) — GNU `sed` constructs in `nmapProgressBar()` fail on BSD `sed` (`bad flag in substitute command`).

**Files:** `nmapAutomator.sh` (`nmapProgressBar`, ~259–287)

**Approach:**

- Replace multi-command GNU `sed -ne '/…/{s/…/…/p}'` patterns with POSIX-friendly parsing (`awk` preferred, or simpler line filters).
- Keep progress output behavior: scan type, percent, elapsed, remaining when stats lines exist; degrade gracefully when they do not.

**Verify:** Run a short Port scan on Linux and (if available) macOS/`busybox sed`; confirm no `sed:` errors and progress still updates.

### 0.2 Non-interactive / stuck recon prompt

**Problem:** [Upstream #71](https://github.com/21y4d/nmapAutomator/issues/71) — recon choice loop can appear stuck; interactive `head`/`sleep` input is fragile for automation.

**Files:** `nmapAutomator.sh` (`recon`, ~532–565)

**Approach:**

- Add `-y` / `--yes` (or `--recon-all`) to skip the 30s prompt and run All.
- Add `--recon-skip` to skip recon tools without waiting.
- Detect non-TTY (`[ ! -t 0 ]`) and default to All (or Skip via flag) without the countdown UI.
- Preserve current 30s default behavior for interactive TTYs when no new flag is set.

**Verify:** `printf '' | ./nmapAutomator.sh -H <host> -t Recon` exits without hanging; with `-y` runs tools immediately.

### 0.3 Small correctness fixes

| Item | Source | Change |
|------|--------|--------|
| Duplicate `--open --open` in UDP scan | [Upstream #63](https://github.com/21y4d/nmapAutomator/issues/63) | Use a single `--open` in `UDPScan` |
| ldap recommended when 3389 open / dnsrecon flags | [Upstream #48](https://github.com/21y4d/nmapAutomator/issues/48) | Gate LDAP recon on 389/636 (not RDP); fix `dnsrecon` invocation to include required `-d` (or equivalent) |
| `sed -i` in Remote network path | Code review (`networkScan`) | Avoid GNU `sed -i`; use temp file + `mv` for POSIX |

**Verify:** Manual recon recommendation dump against a fixture Script nmap file; UDP command line inspection.

### 0.4 Baseline quality tooling

- Add `shellcheck` (with justified disables only where POSIX requires) and document `shellcheck nmapAutomator.sh`.
- Optional GitHub Action: shellcheck on PR; no need for live nmap in CI yet.

**Deliverable:** Script runs cleanly on Linux + macOS for Port/Script; recon can be non-interactive; CI lint green.

---

## Phase 1 — Finish Remote Mode (core scans)

Remote Mode is the unfinished product bet already called out in the README. The **script remains POSIX `/bin/sh`**, but TCP probing needs an external (or shell-specific) backend—POSIX has no built-in TCP connect primitive (`/dev/tcp` is a bash extension and fails on `dash`).

### 1.0 TCP probe backend (prerequisite for 1.1–1.3)

**Constraint:** Do not implement “pure shell” TCP connects that assume `/dev/tcp` or other non-POSIX features.

**Approach:** Add a small `tcpProbe host port timeout` helper with **capability detection**, tried in order:

1. `nc` / `ncat` / `netcat` with a short connect timeout (`-z` / `-w` variants as available)
2. Optional bash `/dev/tcp` **only after a live capability probe** (e.g. attempt a timed open to a known-closed local port or use a feature check). Presence of `/bin/bash` alone is not enough—builds can disable network redirections. Never require bash as the script interpreter.
3. Otherwise: clear error that Remote Port/Full/TCP-Network need `nc` (prefer) or a usable static nmap path—see **`-s` / `-r` interaction** below—and skip those scans

**Bash timeout:** If bash is selected, wrap each `/dev/tcp` attempt so the helper’s `timeout` is enforced (prefer `timeout(1)` when present; otherwise a `sleep`+`kill` watchdog around the bash child). If no timeout mechanism is available, **do not** select the bash backend—fall through to skip.

**`-s` / `-r` interaction:** If a valid static nmap binary is available via `-s` (or auto-detected) **and** no TCP probe backend is available, leave Remote Mode: set `REMOTE=false` and use nmap for those scans (print a one-line notice). If the user forced `-r` **and** nmap is usable, prefer nmap over a missing TCP backend rather than silently skipping; document that `-r` without `nc`/nmap cannot Port/Full/TCP-Network scan.

Document the chosen backend in the scan header. Cap concurrency with a simple job throttle regardless of backend.

### 1.1 Remote Port Scan

**Files:** `portScan()`, `tcpProbe` helper

**Approach:** Use `tcpProbe` over a common-ports list (and optional `-p` port list later); write results in a shape `assignPorts` can consume (or a Remote-specific assigner).

**Out of scope for v1:** Full 1–65535 sweep (defer to 1.2 with stricter rate limits).

### 1.2 Remote Full Scan

Extend probing via the same `tcpProbe` backend to full range with clear progress, lower parallelism, and resume/skip if Port results already exist. Document expected runtime and that this is best-effort vs nmap.

### 1.3 Remote Network Scan (TCP path)

When host is not pingable, implement a lightweight TCP ping (probe 80/443/22 on subnet hosts via `tcpProbe`) instead of the current “not implemented” message.

**Subnet derivation:** `header()` today builds `subnet` only when `HOST` is an IPv4 literal. For hostname targets, after resolving `urlIP`, recompute `subnet` from that address (same `/24` derivation as for literals) before the TCP network sweep. If resolution fails, skip Network TCP discovery with an explicit message—do not probe an empty subnet.

### 1.4 Remote UDP / Recon

- **UDP:** Document as unsupported without raw sockets/nmap, or offer a tiny optional helper only when capabilities exist; do not fake UDP with TCP.
- **Recon:** Run only tools that are present; skip nmap-dependent recommenders; reuse `runRecon` filtering.

**Deliverable:** README Remote Mode checklist updated; Network (ping + TCP), Port, and Full work under `-r` without nmap when a TCP backend is available; honest skip message when none is.

---

## Phase 2 — Recon modernization

Keep optional tools; never hard-fail if missing.

### 2.1 Nuclei (opt-in)

**Source:** [Upstream #80](https://github.com/21y4d/nmapAutomator/issues/80)

- Add nuclei recommendations for HTTP(S) ports in `reconRecommend()`, mirroring nikto/ffuf patterns.
- Prefer safe, tagged templates; document that nuclei is optional and user-controlled via recon prompt / `-y`.

### 2.2 Multi-host / target list

**Source:** [Upstream #73](https://github.com/21y4d/nmapAutomator/issues/73) (community fork interest)

- Accept `-H` repeated or `-iL hosts.txt`.
- Loop `main` per host with separate `${OUTPUTDIR}` trees; fail one host without aborting the batch (configurable).

### 2.3 IPv6

**Source:** [Upstream #65](https://github.com/21y4d/nmapAutomator/issues/65)

- Extend host validation for IPv6; pass appropriate nmap `-6` when needed.
- Defer Remote Mode IPv6 until IPv4 Remote Port is stable.

### 2.4 Explicitly defer / reject

| Request | Why defer |
|---------|-----------|
| IP spoofing ([#67](https://github.com/21y4d/nmapAutomator/issues/67)) | Needs root, network conditions, and drifts toward evasion—not core “automate recon” value |
| Termux-only track ([#78](https://github.com/21y4d/nmapAutomator/issues/78)) | Fix via Phase 0 portability; no separate Termux fork unless bugs remain |

---

## Phase 3 — Maintainability & docs

- Split mega-functions only if Phase 1 forces it (e.g. `remotePortScan.sh` sourced fragment)—avoid drive-by restructure.
- Expand README: non-interactive flags, Remote Mode matrix, macOS notes, “still maintained on this fork” note addressing [upstream #66](https://github.com/21y4d/nmapAutomator/issues/66).
- Add `docs/testing.md`: how to dry-run with recorded nmap outputs under `testdata/`.
- Fixture-based tests: sample `nmap/*.nmap` files + assertions that `assignPorts` / `reconRecommend` emit expected ports/tools (run via `sh` test harness).

---

## Suggested implementation order

```text
0.1 macOS sed fix
0.3 UDP --open + recon LDAP/dnsrecon + sed -i
0.2 non-interactive recon flags
0.4 shellcheck + CI
1.0 tcpProbe backend (nc / optional bash /dev/tcp / clear skip)
1.1 Remote Port
1.3 Remote Network TCP
1.2 Remote Full
1.4 Remote recon policy + docs
2.1 nuclei
2.2 multi-host
2.3 IPv6
3.* docs + fixtures
```

---

## Risks

| Risk | Mitigation |
|------|------------|
| “Pure shell” TCP is not POSIX (`/dev/tcp` = bash) | Capability-detect `nc`/ncat; probe `/dev/tcp` before selecting bash; enforce connect timeout or skip bash; never require bash as `#!/bin/sh` |
| `-s` + `-r` with no `nc` skips scans | Prefer falling back to static/system nmap (`REMOTE=false`) with a notice when TCP backend missing |
| Hostname Network scan has no subnet | Recompute `subnet` from resolved `urlIP` before TCP discovery |
| Remote full-port scan DoS on tiny hosts | Low concurrency, timeouts, document limits; prefer common ports first |
| Breaking POSIX while “fixing” macOS | Prefer `awk`; test with `dash` and BSD sed where possible |
| Scope creep (spoofing, full rewrite) | Stick to phases; one PR per workstream |
| Upstream inactivity | This fork can ship fixes; keep attribution to original author |

---

## Success criteria

1. Port/Script scans work without `sed` errors on Linux and macOS.
2. Recon and All modes can run fully non-interactively.
3. Remote Mode: Network + Port (+ Full) usable without nmap when `nc` (or another detected TCP backend) is present; clear skip otherwise.
4. `shellcheck` clean (or waived with comments) in CI.
5. README accurately reflects Remote Mode and new flags.

---

## Next step after approval

Implement **Phase 0.1 + 0.3** in a first PR (small, high-confidence fixes), then **0.2 + 0.4**, then Remote Port.
