# Ergo Mainnet & Testnet Bytecode Calibration Benchmark (`ergo-redteam-lab v0.6.0`)

**Measured:** 2026-11-29 via read-only `java -jar ergo-redteam-lab-0.6.0.jar audit-live <boxId> --network mainnet` against `https://api.ergoplatform.com` across the 30 unique live Mainnet P2S boxes (`> 964,096 ERG`) and `audit-p2s` against 5 live deployed Ergo Testnet Sigma v6 covenants (**35 unique live on-chain contracts total**).

> **Responsible Disclosure Policy:** This benchmark records **only** public compiled bytecode capability profiles, ErgoTree header versions, byte sizes, and rule calibration telemetry (parse/crash rate and false-positive `ERROR` rate). No uncoordinated third-party vulnerability claims are published here.

---

## 1. Live Ergo Mainnet P2S Calibration Sample (30 Unique Contracts, > 964,096 ERG Combined)

| # | Sample | Box Value (ERG) | ErgoTree Size | Header Ver | Constants | Segregated | Observed Bytecode Capabilities (`ErgoTreeAstAnalyzer`) | AST `ERROR`s |
| :-: | :--- | ---: | ---: | :---: | ---: | :---: | :--- | :---: |
| 1 | `OraclePool_ERG_USD_v2` (`63c38a68…`) | 0.05 | 358 B | `v0` | 9 | `true` | `Blake2b256, PropositionBytes, Tokens` | **0** |
| 2 | `Spectrum_ERG_SigUSD_Pool` (`e0a58e06…`) | 151,746.95 | 412 B | `v1` | 15 | `true` | `PropositionBytes, Tokens` | **0** |
| 3 | `Mainnet_Live_P2S_3` (`a91880b4…`) | 809,301.00 | 228 B | `v0` | 16 | `true` | `ProveDlog, CreationInfo, PropositionBytes` | **0** |
| 4 | `Mainnet_Live_P2S_4` (`658fa85b…`) | 9.00 | 54 B | `v0` | 2 | `true` | `ProveDlog, CreationInfo` | **0** |
| 5 | `Mainnet_Live_P2S_5` (`ca538267…`) | 0.01 | 428 B | `v1` | 15 | `true` | `PropositionBytes, Tokens` | **0** |
| 6 | `Mainnet_Live_P2S_6` (`21206dfa…`) | 1,026.90 | 2,113 B | `v3` (Sigma v6) | 101 | `true` | `Blake2b256, GetVar, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 7 | `Mainnet_Live_P2S_7` (`163ae6b7…`) | 0.01 | 209 B | `v0` | 10 | `true` | `ProveDlog, GetVar, PropositionBytes, Tokens` | **0** |
| 8 | `Mainnet_Live_P2S_8` (`9a25866c…`) | 0.01 | 104 B | `v0` | 4 | `true` | `Tokens` | **0** |
| 9 | `Mainnet_Live_P2S_9` (`12ebc636…`) | 0.01 | 553 B | `v0` | 22 | `true` | `ProveDlog, GetVar, CreationInfo, PropositionBytes, Tokens` | **0** |
| 10 | `Mainnet_Live_P2S_10` (`debf5b1d…`) | 0.01 | 209 B | `v0` | 10 | `true` | `ProveDlog, GetVar, PropositionBytes, Tokens` | **0** |
| 11 | `SigUSD_Bank_or_Holder_1` (`6bf1c42f…`) | 0.03 | 1,279 B | `v0` | 67 | `true` | `Blake2b256, DataInputs, PropositionBytes, Tokens` | **0** |
| 12 | `SigRSV_Contract_2` (`c9e14ffe…`) | 0.01 | 1,287 B | `v0` | 67 | `true` | `Blake2b256, DataInputs, PropositionBytes, Tokens` | **0** |
| 13 | `DexyGold_Contract_3` (`a50211ef…`) | 0.01 | 3,382 B | `v0` | 144 | `true` | `ProveDlog, DataInputs, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 14 | `RSN_Rosen_Contract_4` (`5e57c3fd…`) | 0.00 | 1,287 B | `v0` | 67 | `true` | `Blake2b256, DataInputs, PropositionBytes, Tokens` | **0** |
| 15 | `OraclePool_XAU_or_NFT_5` (`e741c732…`) | 0.01 | 104 B | `v0` | 4 | `true` | `Tokens` | **0** |
| 16 | `Mainnet_Live_P2S_7` (`d5700ea0…`) | 9.00 | 54 B | `v0` | 2 | `true` | `ProveDlog, CreationInfo` | **0** |
| 17 | `Mainnet_Live_P2S_8` (`45ebbfdb…`) | 2.91 | 137 B | `v3` (Sigma v6) | 6 | `true` | `Blake2b256, GetVar` | **0** |
| 18 | `Mainnet_Live_P2S_9` (`b3b9fc86…`) | 0.00 | 59 B | `v3` (Sigma v6) | 3 | `true` | `Tokens` | **0** |
| 19 | `Mainnet_Live_P2S_10` (`51d7c4e7…`) | 3.32 | 1,273 B | `v3` (Sigma v6) | 53 | `true` | `Blake2b256, GetVar, AvlTree, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 20 | `Mainnet_Live_P2S_11` (`5f4c918f…`) | 1,954.60 | 2,113 B | `v3` (Sigma v6) | 101 | `true` | `Blake2b256, GetVar, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 21 | `Mainnet_Live_P2S_12` (`50f36eaf…`) | 6.30 | 2,172 B | `v3` (Sigma v6) | 102 | `true` | `Blake2b256, GetVar, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 22 | `Mainnet_Live_P2S_15` (`ecbf322c…`) | 0.01 | 185 B | `v3` (Sigma v6) | 6 | `true` | `Blake2b256, DataInputs, GetVar, Tokens` | **0** |
| 23 | `Mainnet_Live_P2S_16` (`3b14cb35…`) | 2.97 | 933 B | `v3` (Sigma v6) | 48 | `true` | `ProveDlog, Blake2b256, DataInputs, GetVar, AvlTree, CreationInfo, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 24 | `Mainnet_Live_P2S_17` (`ca70c06b…`) | 9.00 | 54 B | `v0` | 2 | `true` | `ProveDlog, CreationInfo` | **0** |
| 25 | `Mainnet_Live_P2S_19` (`1a01ca16…`) | 0.00 | 371 B | `v3` (Sigma v6) | 19 | `true` | `Blake2b256, Headers, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 26 | `Mainnet_Live_P2S_20` (`fad46ebc…`) | 9.00 | 54 B | `v0` | 2 | `true` | `ProveDlog, CreationInfo` | **0** |
| 27 | `Mainnet_Live_P2S_21` (`10bb4361…`) | 6.00 | 62 B | `v1` | 3 | `true` | `none` | **0** |
| 28 | `Mainnet_Live_P2S_22` (`68717f48…`) | 0.00 | 139 B | `v0` | 5 | `true` | `ProveDlog, DataInputs, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| 29 | `Mainnet_Live_P2S_23` (`e10121ae…`) | 9.00 | 54 B | `v0` | 2 | `true` | `ProveDlog, CreationInfo` | **0** |
| 30 | `Mainnet_Live_P2S_24` (`bcff08aa…`) | 0.03 | 413 B | `v0` | 20 | `true` | `ProveDlog, Blake2b256, DataInputs, PropositionBytes, SelfIdBinding, Tokens` | **0** |

### Mainnet Calibration Telemetry
- **Deserialization & AST Walk Success Rate:** **30 / 30 (100%)** across `v0`: 18, `v1`: 3, `v3`: 9, spanning **54 B to 3,382 B**.
- **False-Positive `ERROR` Rate (`ERGO-AST-001..010`):** **0 / 30 (0.0%)** — zero `--fail-on-error` false breaks on production Mainnet contracts.
- **Advisory `WARNING` Telemetry:** 16 non-blocking advisory warning(s) across 30 live Mainnet contracts (`9 ERGO-AST-004`, `6 ERGO-AST-010`, `1 ERGO-AST-002` — never failing strict CI gates).

---

## 2. Live Ergo Testnet Deployed Sigma v6 P2S Calibration (5 Contracts)

| Deployed Testnet Covenant | ErgoTree Size | Header Ver | Observed Bytecode Capabilities | AST `ERROR`s |
| :--- | ---: | :---: | :--- | :---: |
| `Single-Device Hash Vault L1-128` (Block `#670,037`) | 1,380 B | `v3` | `Blake2b256, GetVar, CreationInfo, PropositionBytes, Tokens` (**ZERO `ProveDlog`!**) | **0** |
| `ScriptlessAdaptorSwap` PTLC (Block `#669,944`) | 83 B | `v3` | `ProveDlog` (**ZERO hash primitives!**) | **0** |
| `CrossChainHashSwap` HTLC (Block `#669,944`) | 255 B | `v3` | `ProveDlog, Blake2b256, Sha256, GetVar, PropositionBytes, SelfIdBinding, Tokens` | **0** |
| `DailyLimitVault` (Block `#669,944`) | 284 B | `v3` | `ProveDlog, GetVar, PropositionBytes, Tokens` | **0** |
| `SocialRecoveryWallet` (Block `#669,946`) | 444 B | `v3` | `ProveDlog, AtLeast, GetVar, PropositionBytes, Tokens` | **0** |

---

## 3. Reproduce Locally (JAR or Docker GHCR)

```bash
# Audit any live Mainnet boxId or P2S address directly (read-only):
java -jar ergo-redteam-lab-0.6.0.jar audit-live 63c38a6831e61f0d355539e0612c9887fed476331bf586fe4e4ce205f4bc27c5 --network mainnet

# Or run via Docker (GHCR):
docker run --rm ghcr.io/a-shannon/ergo-redteam-lab:0.6.0 audit-live 63c38a6831e61f0d355539e0612c9887fed476331bf586fe4e4ce205f4bc27c5 --network mainnet

# Audit an entire directory of .es contracts into ONE unified SARIF 2.1.0 report:
java -jar ergo-redteam-lab-0.6.0.jar audit-dir examples/ --sarif report.sarif --report-html report.html
```
