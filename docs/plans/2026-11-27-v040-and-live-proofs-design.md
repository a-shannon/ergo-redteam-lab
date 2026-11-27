# Design — `ergo-redteam-lab v0.4.0` & Live Ergo Testnet Proofs (`3A`, `3B`, `3C`)

**Date:** 2026-11-27  
**Status:** Approved (`Approche C` + `Option 1` for `3C`)

## Lot 1 — `ergo-redteam-lab v0.4.0`
- **`audit-live <P2S|boxId> [--network mainnet|testnet] [--api <url>]`**: read-only Explorer (`api.ergoplatform.com` / `api-testnet.ergoplatform.com`) or Ergo Node REST client resolving live `ergoTree` bytecode + unspent box count and running full AST bytecode audit + SARIF/JSON/HTML export.
- **`audit-dir <directory> [--config .ergoredteam.yml]`**: recursive `.es` scanner aggregating all findings into single multi-file SARIF 2.1.0 / JSON / HTML reports with lightweight `.ergoredteam.yml` (`ignore-rules`, `exclude`, `fail-on-error`).
- **3 New Compiled AST Rules (`ERGO-AST-006..008`, 18 total rules):**
  - `ERGO-AST-006`: `AvlTree` mutation without `propositionBytes` script continuation lock.
  - `ERGO-AST-007`: Output token check without `SELF.tokens` preservation check (tuned against real Mainnet P2S to avoid false positives).
  - `ERGO-AST-008`: `ProveDHTuple` without identity-point / zero-exponent guard.
- **Responsible Mainnet Calibration (`BENCHMARK_MAINNET.md`)**: calibrate on real public Ergo Mainnet P2S contracts (read-only), publishing **only bytecode capability profiles, tree versions, sizes, and false-positive tuning** — zero uncoordinated vulnerability disclosure on third-party Mainnet contracts.
- **GitHub Marketplace-Ready Action (`action.yml`) & Release `v0.4.0`** (`ergo-redteam-lab-0.4.0.jar` + `SHA256SUMS.txt`).

## Lot 2 — Live Ergo Testnet Proofs (`3A`, `3B`, `3C`)
- **3A (`ergo-private-ecash`)**: Mine `RingNotePool` singleton NFT mint (7 seeded keys) → Deposit `#8` (`0 B` proof) → **1-of-8 Anonymous Linkable Ring Signature Withdrawal** (`448 B` `proveDHTuple` + `InsertOnly AVL+` nullifier) + prove live Testnet node rejection of duplicate `keyImage` double-spend.
- **3B (`ergo-bitcoin-spv`)**: Mine `BitcoinHeaderRelay` singleton NFT at real Bitcoin Mainnet Genesis `#0` → permissionless `0 B` append batch verifying real Bitcoin Mainnet Headers `#1`, `#2`, `#3` (double-SHA256 PoW, 256-bit Bitcoin Core chainwork, MedianTimePast, `AvlTree 0x07`) → EIP-39 anti-backdating refresh/top-up.
- **3C (`ergo-quantum-vault` Tab 7 — Option 1)**: Read-only live inspector of the Block `#670,037` PQ vault (`R4` leaf index, remaining leaves, balance, singleton NFT, zero private seed exposed) + 1-click personal Testnet PQ Vault flow (browser-generated ephemeral WOTS+ seed → Nautilus Testnet lock → pure-JS `0 B` Schnorr WOTS+ spend builder & broadcaster).
