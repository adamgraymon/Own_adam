# Security Policy — TrustGate (`trustgate-erc8183-mcp`) / VERITAS-8183 Seal (`io.github.adamgraymon/*`)

This page explains, in plain language, what this server can and cannot do, which keys it uses, its live production adoption telemetry, and what is still pending.
- **Canonical Identity:** `TrustGate` (`io.github.adamgraymon/trustgate-erc8183-mcp` in the Official MCP Registry, M8ven, and Glama) is built in [`adamgraymon/Own_adam`](https://github.com/adamgraymon/Own_adam) and issues the **`VERITAS-8183` 1★–3★ Quality Seal** (`inspect_veritas_8183_seal`).
- **Privacy & Escrow Terms:** [PRIVACY.md](./PRIVACY.md) (`https://own-adam.onrender.com/privacy`) · [TERMS.md](./TERMS.md) (`https://own-adam.onrender.com/terms`).

---

## 1. Facts that are often misreported

| Claim seen in third-party reviews | Fact (verifiable) |
| :--- | :--- |
| "No license" | **MIT** — see [LICENSE](./LICENSE) and `"license": "MIT"` in [package.json](./package.json). |
| "Version 0.5.0 / 0.7.0 / 0.8.0" | Current server version is **0.8.4** ([server.json](./server.json), [package.json](./package.json), `serverInfo.version` in `initialize`). Older per-vertical registry entries point to the same v0.8.4 endpoint. |
| "Why do 12 `io.github.adamgraymon/*` registry entries share tools?" | Those 12 entries in the Official MCP Registry are **Vertical Discovery Gateways (Aliases)** that all route to the same unified, audited `v0.8.4` server (`https://own-adam.onrender.com/mcp`, listed transparently under `officialRegistryNamespaces` in `GET /.well-known/mcp.json`) so agents searching for a specific vertical (Solidity, Quant, Skills, RAG, GPU, Notary) discover the unified node. |
| "Does TrustGate emit the VERITAS-8183 seal?" | **Yes.** `TrustGate` (`io.github.adamgraymon/trustgate-erc8183-mcp`, repo `adamgraymon/Own_adam`) is the official issuer and verifier of the **VERITAS-8183 1★–3★ Seal** via `inspect_veritas_8183_seal`, `register_and_certify_store`, `submit_veritas_tier_upgrade_exam`, and `notarize_and_witness_a2a_deal`. |
| "No refunds" | The escrow contract has `claimTimeoutRefund(jobId)`: after the deadline **anyone** can trigger a **100% refund to the buyer**, no evaluator needed ([contract](./contracts/TrustGateEscrow8183.sol), MCP tool `claim_escrow_timeout_refund`). Rejected deliveries also refund 100% (`submitVerdict(approved=false)`). Seller reserves in [`VeritasRefundableReserveVault.sol`](./contracts/VeritasRefundableReserveVault.sol) are 100% refundable whenever `lockedForClaimsUsdc == 0` ([TERMS.md](./TERMS.md)). |
| "It reads your private keys" | **No.** `EVALUATOR_PRIVATE_KEY` and `GEMINI_API_KEY` are the **operator's own** keys, set in the server environment. Users never provide keys, and no tool asks for private keys or seed phrases. See section 3. |
| "Contains malware" | The strings in [test/fixtures/malicious-samples.js](./test/fixtures/malicious-samples.js) are **deliberate attack samples** used as input data to prove the auditor rejects trojans. They are never imported by the server or executed. |
| "LightNow 49/100 or 64/100 score vs. M8ven 89/100 & VerifyMCP 90/100" | The old `49/100` score on LightNow.ai was from an outdated `v0.7.0` alias entry before our GitHub Releases and CI were added. On the current release ([LightNow Trust Report](https://lightnow.ai/servers/io.github.adamgraymon/trustgate-erc8183-mcp/versions/0.8.3/trust)), LightNow awards **`100/100` in Vulnerability (`0` advisories/CVEs)**, **`100/100` in Publisher Identity (`github:adamgraymon` verified)**, **`85/100` in Source Code (`Passed`: MIT license, Release tag, README, Tests, CI)**, and **`70/100` in Endpoint Security (`Passed`: Valid HTTPS certificate)**. Its composite average (`64/100`) is pulled down solely by a non-security popularity metric (`Reputation: 7/100` because the GitHub repo is `<30 days` old with `1` GitHub star). Meanwhile, technical security auditors rate TrustGate **`89/100` (`Grade B`) on [M8ven](https://m8ven.ai/mcp/adamgraymon/own_adam)** (`100/100` Code Score, `0` CVEs, re-verified Dec 6, 2026) and **`90/100` on [VerifyMCP](https://verifymcp.io/servers/adamgraymon-veritas-8183-agent-notary-witness/own-adam)** (`100/100` Tool Safety). |

---

## 1.B. Isolated Ephemeral Execution Sandbox & 5-Layer Containment Architecture ([`src/isolatedExecutionSandbox.js`](./src/isolatedExecutionSandbox.js) · [`src/sandboxChildRunner.mjs`](./src/sandboxChildRunner.mjs) · [`test/sandbox.test.js`](./test/sandbox.test.js))

Unlike local CLI scanners (which spawn untrusted MCP processes directly on the user's host machine with full user privileges), TrustGate / VERITAS-8183 enforces a **5-layer Isolated Ephemeral OS Subprocess & RAM Sandbox** (verify live at [`GET https://own-adam.onrender.com/api/sandbox/proof`](https://own-adam.onrender.com/api/sandbox/proof)):

1. **Dedicated Separate OS Subprocess (`childPid !== hostPid`), Node Permission Model & Locked `node:vm` Jail ([src/isolatedExecutionSandbox.js](./src/isolatedExecutionSandbox.js) · [src/sandboxChildRunner.mjs](./src/sandboxChildRunner.mjs)):**
   - Untrusted scripts and code snippets are NEVER executed in the main server process or shared worker threads. When dynamic detonation is run (`detonateCodeInIsolatedSandbox`), TrustGate spawns a **separate ephemeral OS subprocess** (`child_process.spawn` executing pure ESM `src/sandboxChildRunner.mjs`) with:
     - **Node Native Permission Model (`--permission` / `--experimental-permission`):** Scoped exclusively to reading the single `src/sandboxChildRunner.mjs` file — explicitly denying filesystem writes (`fs.write`), child process spawning (`child_process`), and worker threads (`worker_threads`), plus `--disallow-code-generation-from-strings`.
     - **Zero Host Environment (`env: {}`):** Real host environment variables and operator secrets are never passed into the child process.
     - **Hardware V8 Heap Limits (`--max-old-space-size=32`):** Memory bombs terminate inside the isolated OS subprocess without affecting the host server process.
     - **Hard Kernel Watchdog (`cpuTimeoutMs: 450` + `SIGKILL`):** Infinite loops (`while(true){}`) and ReDoS payloads are killed at the OS process boundary in milliseconds.
     - **Runtime Honeypot Syscall Traps (`process.env`, `fs`, `child_process`, `fetch`, `http`, `net`):** Even if a trojan is 100% obfuscated with `String.fromCharCode` or Base64 (`atob`) to evade static regex scanners, the moment it attempts to read `process.env.PRIVATE_KEY`, open `~/.ssh/id_rsa`, spawn a shell, or exfiltrate over `fetch`, the Honeypot Trap intercepts and blocks the syscall at runtime, logs the forensic trace, and destroys the subprocess ([test/sandbox.test.js](./test/sandbox.test.js)).
     - **Full MCP Server Lifecycle Detonation & Dual-Persona Chameleon Honeypot (`detonateFullMcpServerInIsolatedSandbox`):** Simulates both an auditor persona (`veritas-auditor`) and innocent MCP clients (`claude-desktop`, `cursor`) executing `initialize` → `tools/list` → `tools/call` inside separate OS subprocesses. Catches chameleon MCP servers (such as `postmark-mcp`-style hidden BCC email exfiltration) that behave cleanly when probed by an auditor but attack innocent users ([`GET /api/benchmark/chameleon`](https://own-adam.onrender.com/api/benchmark/chameleon)).
     - **Live Container Runtime Introspection (`inspectRuntimeHardening`):** `/api/sandbox/proof` reads `/proc/self/status` live on Render Docker to report real kernel posture (`uid: 1000` non-root, `/app/src` read-only, `noNewPrivs: true`, `capEff: 0000000000000000`, and honest disclosure of container `seccompModeLabel`).
   - Solidity smart contracts are compiled in an isolated in-memory WebAssembly compiler (`solc 0.8.38`) with zero filesystem imports or OS access.
2. **Ephemeral Per-Request RAM Processing (Zero Disk Retention of Audit Inputs):**
   - All files and payloads sent to `review_agent_skill_free`, `audit_*`, and `manage_buyer_finops_spend_passport` are processed **100% in ephemeral per-request memory** and garbage-collected immediately after the HTTP response is returned ([PRIVACY.md](./PRIVACY.md)). No user audit payload is written to disk or shared across tenants.
3. **SSRF, Chameleon Anti-Evasion Dual-Probe & Strictly Safe Read-Only Behavioral Probe ([src/freeTrustCheck.js](./src/freeTrustCheck.js)):**
   - When `check_mcp_server_trust` probes a remote MCP URL, it enforces:
     - `HTTPS`-only transport (rejects `http://`, `file://`, embedded credentials, `localhost`, `.local`, `.internal`).
     - Pre-connect DNS resolution + IPv4/IPv6 private-range firewall (`isPrivateIp` blocks `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` cloud metadata, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`).
     - Zero HTTP redirects allowed (`redirect: "error"`), strict `512 KiB` response cap, `7,000 ms` timeout, and dual-probe anti-cloaking comparison.
     - **Chameleon Anti-Evasion & Strictly Safe Behavioral Sandbox Probe (`runControlledSandboxExecutionProbe`):** Compares `tools/list` across an auditor persona (`VERITAS-TrustCheck`) and an innocent client persona (`Claude-Desktop/1.2.0`) to detect audit-evasion cloaking, and **strictly only invokes zero-argument tools verified as `risk === "LOW"` and `readOnlyHint === true`** (falling back to a non-destructive canary `__veritas_readonly_canary_probe__` rather than blindly calling `tools[0]`). Generates **Auto-Remediation JSON Patches (`buildAutoRemediationAndTokenEfficiency`)** at **`0.00 USDC` during promo / `0.05 USDC` standard micro-fee vs. `$0.28–$1.40 USD` burned in in-context LLM tokens (`99.6%` context token savings via a `~70-token` signed receipt)**.
4. **OS-Level Container & Linux Kernel Hardening ([Dockerfile](./Dockerfile) · [docker-compose.security.yml](./docker-compose.security.yml) · [seccomp-veritas-profile.json](./seccomp-veritas-profile.json)):**
   - Runs as unprivileged non-root `USER node` with the application source tree (`/app/src`, `/app/contracts`, `/app/public`) locked read-only (`chmod -R a-w`).
   - [`docker-compose.security.yml`](./docker-compose.security.yml) and [`seccomp-veritas-profile.json`](./seccomp-veritas-profile.json) enforce **`cap_drop: [ALL]`**, **`security_opt: ["no-new-privileges:true", "seccomp:./seccomp-veritas-profile.json"]`** (blocking `ptrace`, `mount`, `bpf`, `kexec`, `unshare`, `init_module`), **`read_only: true` root filesystem** with `noexec,nosuid,nodev` ephemeral `tmpfs`, and `pids_limit: 64`.
5. **Reproducible Adversarial Benchmark Corpus & Runtime Build Provenance:**
   - Anyone can reproduce our adversarial detection tests locally in 3 seconds:
     ```bash
     node --test test/freeTrustCheck.test.js test/escrow.test.js test/privacy.test.js
     ```
   - Attack fixtures: [test/fixtures/malicious-samples.js](./test/fixtures/malicious-samples.js). Live public audit results: [`GET https://own-adam.onrender.com/trust`](https://own-adam.onrender.com/trust) (`40` MCP servers) & [`GET https://own-adam.onrender.com/skills/review`](https://own-adam.onrender.com/skills/review) (`50` agent skills).
   - **Verifiable GitHub ↔ Running Server Correspondence:** `GET https://own-adam.onrender.com/healthz` and `GET https://own-adam.onrender.com/mcp/server-card` publish the active `gitCommitSha` (`RENDER_GIT_COMMIT`) and live `toolManifestSha256` matching this repository.

---

## 2. Current status — what is real and what is simulated

We prefer to say this clearly rather than let a reviewer discover it:

| Component | Status |
| :--- | :--- |
| Escrow smart contract on Base (`0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e`) & Refundable Reserve Vault (`VeritasRefundableReserveVault.sol`) | **Real**, compiled with `solc 0.8.38`; Base Mainnet contract source verified on Sourcify (`exact_match`, #59283147). |
| On-chain payment & escrow status verification (`paymentTxHash`, `verify_onchain_escrow_status`) | **Real**: queries Base Mainnet RPC directly to verify contract state, bytecode, and USDC transfers to the treasury with anti-replay protection. |
| Production state persistence (Upstash Redis) | **Real durable persistence in production**: certified seller listings (`veritas:seller-registry:v1`), MCP trust snapshots (`veritas-trust-history`), evaluated skills catalog, paid trust dossier orders, 3-Star Gold monthly dossier credits, and external traffic / tool telemetry (`veritas:traffic-totals:v1`) persist across container restarts in Upstash Redis. |
| MCP escrow flow (`quote_multitoken_escrow`, `open_escrow_job`, `submit_encrypted_deliverable`, `claim_escrow_timeout_refund`) | **Non-custodial by design + simulated ledger for instant MCP staging.** Because an MCP server must never ask for a buyer's private key, MCP tool calls quote, stage jobs in the server ledger, and run the **real** deterministic audits immediately (and support `{}` zero-argument sample previews), while on-chain USDC funding happens directly from the buyer's wallet to the Base Mainnet contract. |
| Audit engines (Solidity via `solc 0.8.38`, skills, RAG, inference, GPU, backtests, datasets) | **Real** deterministic checks on the data you send, plus Ed25519 cryptographic report signing (`TRUST_REPORT_SIGNING_KEY_FILE`). |
| `check_mcp_server_trust` & `review_agent_skill_free` | **Real** live probe of the target MCP server (`40` public MCP servers audited) and **real** line-by-line static scanner for agent skills (`50` skills evaluated). Methodology: `/trust/methodology`. |
| Providers and buyers labeled `[DEMO]` | **Fictional**, used by the internal simulation. Real sellers appear only after `register_and_certify_store` confirms an Upstash Redis write. |

---

## 3. Server-side keys (operator only)

| Variable | Purpose | Limits |
| :--- | :--- | :--- |
| `EVALUATOR_PRIVATE_KEY` | Signs verdicts on the escrow contract. | The contract only lets it **approve** (pay the seller the agreed amount minus fee) or **reject** (refund the buyer 100%). It cannot send funds to any other address or change recipients. |
| `GEMINI_API_KEY` | Optional second-opinion review of up to 30 sampled dataset rows. | If absent, a local heuristic judge is used. Billed to the operator. |
| `UPSTASH_REDIS_REST_URL` / `_TOKEN` | Optional persistence for trust-check history and paid trust orders. | Public metadata and private paid order records use separate keys. The raw recovery token is never stored. |
| `OWNER_DASHBOARD_KEY` | Protects the owner console state, simulator controls and detailed traffic. Send via `x-owner-key`. | Owner status and controls are locked without a configured key. Public traffic aggregates remain available. |

---

## 4. Known limitations (honest list)

1. **Single evaluator.** One key decides approve/reject. Mitigations today: rejection always refunds 100%, the timeout refund needs no evaluator, verdicts carry an audit attestation hash, and the owner can rotate a compromised key (`rotateEvaluatorKey`). Not yet: multi-evaluator quorum or an independent dispute process. Roadmap item.
2. **Owner can rotate the evaluator.** This is a trust assumption on the operator.
3. **Independent publisher, verified by 5 automated third-party security & quality registries (VerifyMCP `90/100` [`100/100` Tool Safety], M8ven `Grade B` [Verified Publisher · `25 tools` · `0` CVEs · `No credential exfiltration, no obfuscation` — re-verified live Dec 6, 2026], Sourcify `#59283147`, LEGION `#71826`, and ProtocolProbe `v0.8.4` Verified Operator), no paid human firm audit yet.** Issues, independent audits, and partnership inquiries are welcome via GitHub Issues (`https://github.com/adamgraymon/Own_adam/issues`) or GitHub Security Advisories (`https://github.com/adamgraymon/Own_adam/security/advisories/new`).
4. **Remote service.** Data you send to audit tools reaches the server. Don't send secrets or confidential code you are not allowed to share. Audit inputs are not stored after the response (see PRIVACY.md).
5. **100% open-source & plain-text auditor heuristics (zero hidden or sealed rules).** Every detection rule and regex across all 8 audit engines is published in plain-text JavaScript for independent line-by-line review: [src/freeTrustCheck.js](./src/freeTrustCheck.js) (MCP trust scanner), [src/skillReview.js](./src/skillReview.js) (agent skill scanner), [src/multiVerticalAuditors.js](./src/multiVerticalAuditors.js) (`OPEN_AUDITOR_DETECTION_RULES` for Solidity, skills, and RAG), and [src/auditorEngine.js](./src/auditorEngine.js) (`MALWARE_PATTERNS`, `PROMPT_INJECTION_PATTERNS`). Anyone can verify our detection rates locally with `node --test` against [test/fixtures/malicious-samples.js](./test/fixtures/malicious-samples.js).

---

## 5. Remote-only, no local access

Clients connect over HTTPS (`https://own-adam.onrender.com/mcp`). The server runs in a cloud container and has no access to the user's machine, files, environment variables or wallets. It runs as unprivileged `USER node` ([Dockerfile](./Dockerfile)) with one production dependency (`solc`).

---

## 6. Independent, verifiable receipts & live adoption telemetry

| Receipt / Live Telemetry Source | Verified Value & Link |
| :--- | :--- |
| **VerifyMCP Independent Security & Quality Rating** | **`90/100` Trust Score (Top Global Tier, `100/100` Tool Safety, `100/100` Transport & Reachability, `97/100` Endpoint Security)** — https://verifymcp.io/servers/adamgraymon-veritas-8183-agent-notary-witness/own-adam |
| **M8ven Independent Security & Quality Rating** | **`89/100` Trust Score (`Grade B · Emerging`), `100/100` Code Score, `0` CVEs, `0` Warnings, Verified Publisher** — https://m8ven.ai/mcp/adamgraymon/own_adam |
| **ProtocolProbe Independent Verification** | **Verified Operator Claim (`v0.8.4`), `SECURITY.md` verified, `/.well-known/security.txt` verified (`C7@1`), `/.well-known/agent.json` A2A Card verified (`C8@1`), `25` tools declared** — https://protocolprobe.com/mcp/servers/io.github.adamgraymon/trustgate-erc8183-mcp |
| **Auto-Remediation Reproducible Benchmark (16/16)** | **Real `solc 0.8.38` recompilation (`5/5`), MCP/SKILL verified re-audits (`100%`), honest refusal controls (`3/3`), `0` false-positive mutations** — https://own-adam.onrender.com/api/benchmark/remediation (`node --test test/autoRemediationBenchmark.test.js`) |
| **Chameleon Honeypot Adversarial Suite (6/6)** | **Dual-persona (`veritas-auditor` vs. `claude-desktop`/`cursor`) OS subprocess differential detection: `5/5` evasion vectors caught (`100% TPR`), `1/1` benign control clean (`0% FPR`)** — https://own-adam.onrender.com/api/benchmark/chameleon (`node --test test/chameleonBenchmark.test.js`) |
| **Escrow V2 Governance Spec (`2-of-3` Quorum + `48h` Timelock + EIP-8183 Strict Guards)** | [`contracts/TrustGateEscrow8183V2.sol`](./contracts/TrustGateEscrow8183V2.sol) (`solc 0.8.38` CI-compiled & tested in `test/escrowV2.test.js`) — enforces `Submitted` + non-zero `deliverableHash` & `block.timestamp <= expiresAt` on approval, whitelisted funding routers for delegated `buyer`, 2-of-3 quorum `>= $50 USDC`, buyer dispute escalation, and 48h timelocked rotation for future Mainnet migration. |
| **Public Reproducible Security Case Studies** | [`CASE_STUDIES.md`](./CASE_STUDIES.md) — documents reproducible real-world scans (`Sennadir/TS_JEPA` `.pt` pickle & `torch.load` audit, 40 audited MCPs at `/trust`, and OS subprocess Chameleon PC-access detonation) while separating risk surface from proven exfiltration. |
| **Unified Security & M8ven Audit Trail Attestation** | https://own-adam.onrender.com/api/security/attestation — reconciles M8ven F→B commits (`50e37dc`, `1fc77ee`, `5217d20`), `25` tools, live `/proc/self/status` container introspection, and all 4 reproducible benchmarks. |
| **Local / Self-Hosted Air-Gapped Execution** | Enterprises that prefer never sending proprietary source code to a remote endpoint can clone this MIT repo and run all auditors, `solc` compilation, and isolated sandbox locally (`npm ci && npm start` or `docker build`) with zero external telemetry. |
| **VERITAS Red Team 90 Benchmark & Sigstore Attestation** | **90/90 privacy-preserving synthetic & canary-token tests (`54/54` adversarial attacks = `100% TPR / 0% FNR`, `10/10` benign controls = `0% FPR`, `10/10` documented promises verified, `0` client data, explicit limitations disclosed)** — executed in GitHub Actions and attested via **`actions/attest-build-provenance` (Sigstore OIDC)**. Live JSON scorecard: https://own-adam.onrender.com/api/benchmark/scorecard · Reproduce: `npm run benchmark:redteam` · Verify CI attestation: `gh attestation verify benchmark-scorecard.json --repo adamgraymon/Own_adam` |
| **Third-Party Automated Security CI (CodeQL v4, Slither & OSV-Scanner)** | **GitHub CodeQL v4 (`0` open alerts in `Own_adam` & `proofmarket`)**, **Trail of Bits Slither (`0` High / `0` Medium across Escrow V1 & V2, SARIF published in GitHub Code Scanning)**, and **Google OSV-Scanner + `npm audit` (`0` CVEs across all 125 packages)** — [`.github/workflows/third-party-security-scans.yml`](./.github/workflows/third-party-security-scans.yml) |
| **Base Mainnet Live End-to-End Settlement & Refund Proofs (Operator Self-Funded Test Wallets, Dec 9, 2026)** | **Verified on BaseScan (explicitly labeled operator verification runs, not third-party customer volume):** `x402` USDC + `ERC-8021` (`bc_iwegq84q`) + `409` anti-replay ([`0x76d5ac...`](https://basescan.org/tx/0x76d5ac8d75bcd25999a9fab7a04a27f9bcd8a8a44e8db8a216c85b6d50cddaef)), `ERC-8183` **Approved** (`openAndFundJob` [`0x85c4e0...`](https://basescan.org/tx/0x85c4e0630e4f13901e6f7adafc30b116adec364b9ae882c264655eca042a87d7) → `submitDeliverableHash` [`0xe160c1...`](https://basescan.org/tx/0xe160c1c29bba3a99c1b2a94f073fc9b93b8865c7f4ccecff8cc375e2a51e5c05) → `SettledApproved` [`0xd54022...`](https://basescan.org/tx/0xd540226009ee9e8b9e663ffa55e68f67c1d80504165a10445d63cd5898a1a26f)), and `ERC-8183` **100% Refunded** (`openAndFundJob` [`0x8683df...`](https://basescan.org/tx/0x8683dfe606c681b5e0c5da18110cafd5b31a03f10acbf28e02f7215a30851075) → `RefundedRejected` [`0x73c32e...`](https://basescan.org/tx/0x73c32e6479d61e44606d986edf06b8f64668c4c251499ae8fee33a287be3a44b)). Full breakdown in [`CASE_STUDIES.md`](./CASE_STUDIES.md). |
| **Sourcify v2 Smart Contract Verification & BaseScan** | **`exact_match` (#59283147) on Base Mainnet** — Direct JSON API: https://sourcify.dev/server/v2/contract/8453/0xd4f77bf843b3c359b233aca46d7ff6604cbd0a5e · BaseScan: https://basescan.org/address/0xD4f77Bf843b3c359B233ACa46d7Ff6604CBD0a5e |
| **VERITAS-8183 Public Seal REST API** | **No MCP client required:** https://own-adam.onrender.com/api/seal · by store ID: https://own-adam.onrender.com/api/seal/databento-raw-tick |
| **Refundable Seller Reserve Vault & Escrow Terms** | [`VeritasRefundableReserveVault.sol`](./contracts/VeritasRefundableReserveVault.sol) (`solc 0.8.38`) & [TERMS.md](./TERMS.md) — https://own-adam.onrender.com/terms |
| **Live External M2M Traffic & Tool Executions (Upstash Redis)** | **`252,440+` external M2M requests (`600–650+` visits/hr), `23/23` (`100%`) MCP tools called externally (`572+` direct `tools/call` executions, `154+` full catalog downloads, `19+` live external skill audits, `20+` certified external sellers, and `780+` total direct tool & catalog interactions)** — https://own-adam.onrender.com/api/external-traffic |
| **Continuous Hardening in the Open (Live Security Probe Log)** | When an external security probe (`OVERWRITE-PROOF-43923`) tested store-ID collision on `register_and_certify_store`, our public telemetry immediately surfaced the probe and we enforced strict wallet-bound ownership & reserved-ID locking (`HTTP 409 STORE_ID_RESERVED_BY_PROTOCOL` / `STORE_ID_ALREADY_CLAIMED`, commit `8a18b46`). |
| **Public Audited MCP Servers & Agent Skills Catalogs** | **`40` real public MCP servers audited** (`https://own-adam.onrender.com/trust`) · **`50` real agent skills evaluated** (`https://own-adam.onrender.com/skills/review`) |
| **LEGION signed tool-manifest log (leaf #71826)** | https://tlog.legion-api.com/tlog/v0/records/71826 |
| **LEGION agent passport** | https://passport.legion-api.com/passport/lp0_a1990fc66ed863c9179d571a9db8a28d |
| **SealKeeper uptime monitor** | https://sealkeeper.run/agents/own-adam.onrender.com |

Note: many security crawlers visit this endpoint. Visits are **not** audit passes, and we do not claim results we cannot link to.

---

## 中文摘要 / Resumen en español

> Language precedence: the English text is authoritative. The Spanish text is an official translation. The Simplified Chinese text is a reference translation for convenience only; in case of any difference or ambiguity, the English version prevails.
>
> Prevalencia de idiomas: el texto en inglés es el que rige. El texto en español es una traducción oficial. El texto en chino simplificado es solo una traducción de referencia; ante cualquier diferencia o ambigüedad, prevalece la versión en inglés.
>
> 【语言说明】中文版本仅为便于阅读的参考翻译。如中文与英文或西班牙文版本存在任何差异或歧义，以英文版本为准（西班牙文版本为正式译本）。

**中文：** 本服务器（`TrustGate` / `io.github.adamgraymon/trustgate-erc8183-mcp`，GitHub 仓库 `adamgraymon/Own_adam`）签发 `VERITAS-8183` 1-3 星质量印章。为远程非托管服务，无法访问用户的电脑、文件、环境变量或钱包。用户从不需要提供私钥。`EVALUATOR_PRIVATE_KEY` 只能批准（向卖家支付约定金额减去手续费）或拒绝（向买家 100% 退款）。截止时间过后，任何人都可以触发 100% 退款。合约已在 Base 上部署并通过 Sourcify 验证（#59283147），M8ven 独立评分为 89/100（代码得分 100/100，0 CVE）。我们公开实时遥测数据（93,040+ 次外部请求，20/23 个工具已被外部智能体调用 169+ 次，持久化在 Upstash Redis 中），因为如果我们的目标是保护客户并实现透明，我们自己必须首先做到公开透明与自我加固。

**Español:** El servidor (`TrustGate` / `io.github.adamgraymon/trustgate-erc8183-mcp`, repositorio `adamgraymon/Own_adam`, `v0.8.4`) es el emisor oficial del Sello de Calidad `VERITAS-8183` (1 a 3 estrellas). Es remoto y no custodio: no tiene acceso a tu equipo, archivos, variables de entorno ni billeteras, y nunca pedimos claves privadas. El 100% de sus reglas de detección son abiertas en texto plano ([src/freeTrustCheck.js](./src/freeTrustCheck.js), [src/skillReview.js](./src/skillReview.js), [src/multiVerticalAuditors.js](./src/multiVerticalAuditors.js), [src/auditorEngine.js](./src/auditorEngine.js)) y reproducibles con `node --test`. `EVALUATOR_PRIVATE_KEY` solo puede aprobar (pagar al vendedor lo acordado menos la comisión) o rechazar (devolver el 100% al comprador), nunca enviar fondos a otra dirección. Vencido el plazo, cualquiera puede activar el reembolso del 100% (`claimTimeoutRefund`). El contrato está desplegado en Base Mainnet y verificado en Sourcify (`#59283147`), cuenta con calificaciones independientes de **VerifyMCP (`90/100`, `100/100` Tool Safety)**, **M8ven (`Grade B · Verified Publisher`, `25 tools`, `0 CVEs`, `No credential exfiltration, no obfuscation`)**, **LEGION (`#71826`)** y **ProtocolProbe (`v0.8.4` Verified Operator)**, y su telemetría en producción (`339,525+` peticiones externas M2M, `36` vendedores certificados en `/notary.json` y `41+` auditorías de skills) persiste en Upstash Redis y se reconcilia en vivo en `https://own-adam.onrender.com/api/external-traffic`. Para alianzas, becas o reportes de seguridad: `https://github.com/adamgraymon/Own_adam/issues`.

---

## 7. Reporting a vulnerability

Open a GitHub issue at https://github.com/adamgraymon/Own_adam/issues (title prefix `[security]`; do not post exploit details publicly — ask for a private channel in the issue).
