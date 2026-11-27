# Ergo Red-Team Lab — Drop-In ErgoScript Audit CLI, SARIF 2.1.0 Scanner & 25-Mutator eUTXO Fuzzer

[![CI](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-redteam-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Live Interactive Wargame & Browser ErgoScript Static Auditor:** [https://a-shannon.github.io/ergo-redteam-lab/](https://a-shannon.github.io/ergo-redteam-lab/)

A practical, reusable open-source security toolkit for **Ergo Sigma v6 (`treeVersion = 3`)** smart-contract teams:
1. **Drop-In `audit-file <contract.es>` CLI & Static Analyzer (`10 ERGO-SEC Rules`)** — scans ANY external `.es` contract for Ergo-specific eUTXO traps (Sigma IR `getVar.get` hoisting crashes, unauthenticated `CONTEXT.dataInputs`, double-satisfaction, missing covenant continuation, unchecked `OUTPUTS(k)`, unbounded preimage length, `AvlTree` flag downgrade, EIP-39 rent backdating, `secp256k1` point-at-infinity, trivial `sigmaProp(true)`), compiles on `sigma-state 6.0.3`, outputs exact Mainnet/Testnet P2S addresses, and emits **GitHub Code Scanning SARIF 2.1.0**, **JSON**, and **HTML** audit reports!
2. **Reusable 25-Mutator eUTXO Adversarial Fuzzer (`RedTeamFuzzer.audit(scenario)`)** — drop any honest spending transaction into `RedTeamFuzzer.audit(...)` in Scala tests to automatically bombard your contract with 25 hostile mutations across 6 real Ergo vulnerability classes.
3. **6 Vulnerable-vs-Hardened CTF Wargame Challenges** — 6/6 vulnerable contracts automatically broken (`25.0%–92.9%`), 6/6 hardened counterparts `100.0%` clean & verified **6/6 byte-for-byte against official `ergo-6.0.3.jar`**.

---

## Drop-In Usage on Your Own ErgoScript Contracts

### Option A — Instant Standalone Fat JAR (Zero `sbt` Required! ~2s in CI)

Download the prebuilt fat JAR from **[GitHub Releases (`v0.2.0`)](https://github.com/a-shannon/ergo-redteam-lab/releases/tag/v0.2.0)** and run directly with Java 17+:

```bash
curl -fsSL -o ergo-redteam-lab.jar \
  https://github.com/a-shannon/ergo-redteam-lab/releases/download/v0.2.0/ergo-redteam-lab-0.2.0.jar

# 1. Audit ANY external .es file & emit GitHub SARIF 2.1.0 + JSON + HTML:
java -jar ergo-redteam-lab.jar audit-file your_contract.es --sarif report.sarif --report-json report.json --report-html report.html

# 2. Gate CI on hardened contracts (exits non-zero on any ERROR finding):
java -jar ergo-redteam-lab.jar audit-file your_contract.es --fail-on-error

# 3. Inspect any compiled ErgoTree hex (header version, bytes, Testnet & Mainnet P2S):
java -jar ergo-redteam-lab.jar audit-tree <ergoTreeHex>
```

### Option B — From Source (`sbt`)

```bash
sbt "run audit-file examples/vulnerable_escrow.es --sarif report.sarif --report-json report.json --report-html report.html"
sbt "run audit-file examples/hardened_escrow.es --fail-on-error"
sbt "run audit-ctf --sarif ctf.sarif --report-html ctf.html"
sbt "test" "run demo"
sbt "run node-parity http://127.0.0.1:9052"
sbt assembly   # rebuild standalone fat JAR
```

See [examples/reusable-redteam-ci.yml](examples/reusable-redteam-ci.yml) to drop **GitHub Code Scanning SARIF** directly into your own Ergo repository's CI!

---

## Reusable 10 Static Rules (`StaticAnalyzer.scala`)

| Rule ID | Severity | Vulnerability Class Caught |
| :--- | :---: | :--- |
| `ERGO-SEC-001` | ERROR | Unguarded `getVar[T](id).get` Sigma IR top-level hoisting crash |
| `ERGO-SEC-002` | ERROR | Unauthenticated `CONTEXT.dataInputs` oracle/config read (missing `.tokens` NFT check) |
| `ERGO-SEC-003` | WARNING | Potential eUTXO Double-Satisfaction (payout without `SELF.id` receipt binding) |
| `ERGO-SEC-004` | ERROR | Missing covenant script continuation (`OUTPUTS(0).propositionBytes == SELF.propositionBytes`) |
| `ERGO-SEC-005` | WARNING | Unchecked `OUTPUTS(1+)` indexing without `OUTPUTS.size` guard |
| `ERGO-SEC-006` | WARNING | Unbounded hash preimage length (trailing-byte witness malleability) |
| `ERGO-SEC-007` | WARNING | `AvlTree` mutation without verifying flags / full successor equality |
| `ERGO-SEC-008` | WARNING | Missing EIP-39 `creationInfo._1` storage-rent freshness guard |
| `ERGO-SEC-009` | ERROR | `proveDHTuple` without `secp256k1` identity / point-at-infinity guard |
| `ERGO-SEC-010` | NOTE | Literal `sigmaProp(true)` branch audit notice |

---

## Scope & Disclaimer

Open-source MIT developer security toolkit and educational wargame. Passing automated static rules and 25 mutators significantly raises confidence against common eUTXO bugs but does not replace a full manual protocol audit before deploying live mainnet funds.
