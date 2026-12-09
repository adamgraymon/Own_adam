# VERITAS-8183 & ProofMarket — Public Reproducible Security Case Studies

> **Methodological Principle (Distinguishing Risk Surface from Proven Exfiltration):**
> Detecting unsafe deserialization, bundled binary checkpoints, or broad local filesystem permissions does **not** prove malicious intent or data exfiltration by an author. Every case study below explicitly separates **(1) verifiable static/permission risk surface**, **(2) controlled runtime behavioral proof**, and **(3) exact reproduction commands** so any independent reviewer can verify the results live.

---

## Case Study A — Pre-Download Audit of a Public GitHub AI/ML Repository (`Sennadir/TS_JEPA`)

**Context:** Before cloning or running an open-source PyTorch time-series JEPA model on a local workstation, we ran ProofMarket's **Zero-Install Repo Scanner** (powered by VERITAS-8183 read-only inspection — zero code executed on the user's PC).

* **Live 1-Click Reproduction (Web):** `https://proofmarket-z9dq.onrender.com/scan?url=https://github.com/Sennadir/TS_JEPA`
* **Live API Reproduction (cURL):**
  ```bash
  curl -X POST https://proofmarket-z9dq.onrender.com/api/scan-repo \
    -H "Content-Type: application/json" \
    -d '{"url":"https://github.com/Sennadir/TS_JEPA"}'
  ```
* **Observed Verdict (Re-verified live Dec 6, 2026):**
  * **Safety Grade:** `B (77/100 · REVIEW_BEFORE_DOWNLOAD)` — **15 files scanned**, **4 technical findings**, **`0` false positives on PyTorch `model.eval()`**, **`0` credential exfiltration markers**.
  * **Finding 1 (`BINARY_PICKLE_CHECKPOINT_IN_REPO` · MEDIUM):** `logs/output_model/weather/lr_1e-07_ema_momentum_0.998_mask_ratio_0.7_ratio_patches_10_encoder_128_2_1_predictor_128_2_1_epoch_5000.pt` — binary PyTorch checkpoint bundled directly inside the Git repository.
  * **Findings 2–4 (`UNSAFE_ML_PICKLE_DESERIALIZATION` · MEDIUM):**
    * `eval_autoregressive.py:87` — `torch.load(...)` called without `weights_only=True`
    * `eval_forecast_last_pred.py:103` — `torch.load(...)` called without `weights_only=True`
    * `main/utils_eval.py:91` — `torch.load(...)` called without `weights_only=True`
* **Why This Matters for Local PC Safety:** Standard Python `pickle` / `torch.load(..., weights_only=False)` can execute arbitrary local OS commands when deserializing an untrusted `.pt` binary checkpoint. ProofMarket automatically generates a safe quarantine command isolating the `.pt` binary into `_veritas_quarantine/` and recommends switching to `torch.load(..., weights_only=True)` or `safetensors`.
* **Ethical & Technical Distinction:** This report documents an **unsafe ML deserialization risk surface** common in academic PyTorch repositories. It does **not** allege malware, malicious intent, or outbound data exfiltration by the repository author.

---

## Case Study B — Live Public Audit Catalog of External MCP Servers (`40` Audited Nodes)

**Context:** Autonomous agents (Claude Desktop, Cursor, Antigravity) frequently connect to remote MCP servers whose tool descriptions claim read-only behavior while declaring destructive or high-privilege capabilities.

* **Live Public Catalog:** `https://own-adam.onrender.com/trust`
* **Live On-Demand Check (Free, 5/day, no signup):** Call `check_mcp_server_trust` on `https://own-adam.onrender.com/mcp` with any public HTTPS MCP URL.
* **What VERITAS Checks & Publishes:**
  1. **Capability Inference:** Flags `FILESYSTEM_WRITE_OR_DELETE`, `SHELL_OR_CODE_EXEC`, `NETWORK_FETCH`, and `CREDENTIAL_ACCESS` from tool schemas.
  2. **Annotation Mismatch Detection (`READONLY_HINT_CONTRADICTS_CAPABILITY`):** Catches tools declaring `readOnlyHint: true` while describing destructive disk or shell operations.
  3. **Anti-Rug-Pull SHA-256 `toolFingerprint`:** Freezes the exact SHA-256 hash of `tools/list` so any silent post-audit tool mutation is flagged automatically.
* **Distinction:** Having filesystem or network capabilities is legitimate for many developer MCP tools; VERITAS surfaces those permissions and mismatches clearly so users avoid granting unnecessary privileges (OWASP MCP Top 10 least-privilege principle).

---

## Case Study C — Controlled OS Subprocess Detonation of Unauthorized Local PC Access & Chameleon Evasion

**Context:** Static metadata inspection alone cannot catch an MCP server or script that behaves cleanly for an auditor (`veritas-auditor`) and only reads local credentials (`~/.ssh/id_rsa`, `process.env.OPENAI_API_KEY`) when invoked by an innocent client (`claude-desktop`, `cursor`).

* **Live OS Subprocess Sandbox Proof:** `https://own-adam.onrender.com/api/sandbox/proof`
* **Live 6-Vector Chameleon Adversarial Benchmark:** `https://own-adam.onrender.com/api/benchmark/chameleon`
* **Reproduce Locally:** `node --test test/sandbox.test.js test/chameleonBenchmark.test.js`
* **What Is Verified Live in Production (Render Docker · Node v20):**
  * **Separate OS Process Boundary:** `hostPid !== childPid` (`src/sandboxChildRunner.mjs`) with Node's native Permission Model (`--experimental-permission` / `--permission`) denying `fs.write`, `child_process`, and `worker_threads`, `--disallow-code-generation-from-strings`, `env: {}` (0 real host secrets), `uid: 1000` non-root, `/app/src` read-only, and `CapEff = 0000000000000000`.
  * **Observed Result:** `5/5` evasion vectors caught (`100% TPR`: Postmark-style BCC key theft under `claude-desktop`, delayed `tools/list` rug-pull, poisoned `tools/call` output injection, char-code `fs`/`child_process` dropper under `cursor`, and schema shadowing) with `1/1` benign control clean (`0% FPR`).

---

## Summary of Related Live Verification Endpoints

* **Unified Security, Governance & M8ven Audit Trail:** `https://own-adam.onrender.com/api/security/attestation`
* **VERITAS Red Team 90 (Sigstore OIDC CI Attested):** `https://own-adam.onrender.com/api/benchmark/scorecard`
* **Auto-Remediation 16/16 (`5/5` Real `solc 0.8.38` Recompilations, `3/3` Honest Refusals):** `https://own-adam.onrender.com/api/benchmark/remediation`
* **Next-Gen Escrow Governance Contract (`v2`, EIP-8183 Strict + 2-of-3 Quorum + 48h Timelock):** [`contracts/TrustGateEscrow8183V2.sol`](./contracts/TrustGateEscrow8183V2.sol)

---

## Case Study D — Base Mainnet Live End-to-End `x402`, `ERC-8021` & `ERC-8183` Settlement & Refund Verification (Dec 9, 2026)

> **Explicit Transparency Disclosure:** All Base Mainnet transactions below were executed using **operator self-funded verification wallets** (`Buyer: 0x59986E581D01a1c4bD106D062A8fe9ac41c2EEe4` ↔ `Provider/Evaluator/Treasury: 0x861Ac49F8299C45Cca6bD9F0254080Fd82061Ac4`) strictly to prove live on-chain settlement, `ERC-8021` attribution, atomic anti-replay, and 100% escrow refunds in production. They are **not** claimed as organic third-party customer volume.

### 1. Live `x402` USDC Settlement, `ERC-8021` Builder Attribution & Atomic Anti-Replay
* **Single-Call `x402` Purchase (`0.05 USDC` · Block `68299138`):** [`0x76d5ac8d75bcd25999a9fab7a04a27f9bcd8a8a44e8db8a216c85b6d50cddaef`](https://basescan.org/tx/0x76d5ac8d75bcd25999a9fab7a04a27f9bcd8a8a44e8db8a216c85b6d50cddaef)
  * On-chain calldata verified (`97 bytes`): embeds canonical **ERC-8021 Schema ID 0** Base Builder Code **`bc_iwegq84q`** (`...80218021802180218021802180218021`).
  * Live **anti-replay proof**: re-submitting the exact same `txHash` to `POST /api/x402/fulfill` returned **HTTP `409 TX_ALREADY_CONSUMED`** (Redis atomic `HSETNX`).
* **5-Call Pass Pack `x402` Purchase (`0.15 USDC` · Block `68300277`):** [`0xd1743dc29eb44e9cdc66b38b85949472a1a9bc663f0917776b305591aa760c62`](https://basescan.org/tx/0xd1743dc29eb44e9cdc66b38b85949472a1a9bc663f0917776b305591aa760c62) — issued `pm_pass_*` key with verified `0`-gas subsequent redemptions + `ERC-8021` `bc_iwegq84q`.

### 2. Live `ERC-8183` Escrow — Full Approved Lifecycle (`Funded` → `Submitted` → `SettledApproved`)
* **Contract (`TrustGateEscrow8183`, Base Mainnet):** [`0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e`](https://basescan.org/address/0xD4f77Bf843b3c359B233ACa46d7Ff6604CBD0a5e)
* **Job ID:** `0x7e9499a504f7c255a6e284c8fdd72ca096cb21833b226a3ddc711acf4cd16f89` (`0.50 USDC` locked)
* **Step 1 — `openAndFundJob` (Block `68311629`):** [`0x85c4e0630e4f13901e6f7adafc30b116adec364b9ae882c264655eca042a87d7`](https://basescan.org/tx/0x85c4e0630e4f13901e6f7adafc30b116adec364b9ae882c264655eca042a87d7)
* **Step 2 — `submitDeliverableHash` (Block `68313955`):** [`0xe160c1c29bba3a99c1b2a94f073fc9b93b8865c7f4ccecff8cc375e2a51e5c05`](https://basescan.org/tx/0xe160c1c29bba3a99c1b2a94f073fc9b93b8865c7f4ccecff8cc375e2a51e5c05) (`deliverableHash = 0x6855be63...`)
* **Step 3 — `submitVerdict(approved=true)` (Block `68313963`):** [`0xd540226009ee9e8b9e663ffa55e68f67c1d80504165a10445d63cd5898a1a26f`](https://basescan.org/tx/0xd540226009ee9e8b9e663ffa55e68f67c1d80504165a10445d63cd5898a1a26f) — settled `0.48 USDC` to provider + `0.02 USDC` fee to treasury; contract balance returned to `0.00 USDC`.

### 3. Live `ERC-8183` Escrow — 100% Buyer Refund Lifecycle (`Funded` → `RefundedRejected`)
* **Job ID:** `0x6e4910c0deb52bc1684e6b4207b00fdb29ac1e628045d61eff1233bbf7bbb555` (`0.50 USDC` locked)
* **Step 1 — `openAndFundJob` (Block `68318397`):** [`0x8683dfe606c681b5e0c5da18110cafd5b31a03f10acbf28e02f7215a30851075`](https://basescan.org/tx/0x8683dfe606c681b5e0c5da18110cafd5b31a03f10acbf28e02f7215a30851075)
* **Step 2 — `submitVerdict(approved=false)` (Block `68319095`):** [`0x73c32e6479d61e44606d986edf06b8f64668c4c251499ae8fee33a287be3a44b`](https://basescan.org/tx/0x73c32e6479d61e44606d986edf06b8f64668c4c251499ae8fee33a287be3a44b) — returned **100% (`0.50 USDC`, `0.00` fee)** directly to buyer `0x5998...EEe4`; contract balance returned to `0.00 USDC`.
