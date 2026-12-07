/**
 * Native A2A (Agent-to-Agent) Protocol JSON-RPC 2.0 Adapter & Base Mainnet USDC Reserve Verifier
 *
 * Implements:
 * 1. `verifyBaseMainnetUsdcReserveOnChain`: Live Base Mainnet `eth_call` `balanceOf(address)`
 *    on USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913) so 3-Star Gold Seal candidates
 *    cannot self-declare fake reserves.
 * 2. `handleA2aJsonRpc`: Google / Linux Foundation A2A JSON-RPC 2.0 endpoint (`POST /a2a`)
 *    supporting `message/send`, `tasks/send`, `tasks/get`, `tasks/cancel`, and
 *    `agent/authenticatedExtendedCard`, with Upstash Redis persistence (`veritas:a2a-tasks:v1`).
 */

import crypto from "node:crypto";
import { buildMcpTrustReport, probeMcpServerLive } from "./freeTrustCheck.js";
import { runLiveSandboxVerificationProof } from "./isolatedExecutionSandbox.js";
import { reviewAgentSkillFree } from "./skillReview.js";
import { activeBackend, executeUpstashCommand } from "./trustStore.js";

export const A2A_PROTOCOL_VERSION = "0.3.0";
export const BASE_MAINNET_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_MAINNET_RPC_URL = "https://mainnet.base.org";
const A2A_TASKS_REDIS_KEY = "veritas:a2a-tasks:v1";

const inMemoryA2aTasks = new Map();

function trimTaskCache() {
  if (inMemoryA2aTasks.size > 200) {
    const oldestKey = inMemoryA2aTasks.keys().next().value;
    if (oldestKey) inMemoryA2aTasks.delete(oldestKey);
  }
}

async function persistA2aTask(task) {
  inMemoryA2aTasks.set(task.id, task);
  trimTaskCache();
  if (activeBackend() === "upstash-redis") {
    await executeUpstashCommand(["HSET", A2A_TASKS_REDIS_KEY, task.id, JSON.stringify(task)]).catch(() => {});
  }
  return task;
}

async function loadA2aTask(taskId) {
  if (!taskId) return null;
  if (inMemoryA2aTasks.has(taskId)) return inMemoryA2aTasks.get(taskId);
  if (activeBackend() === "upstash-redis") {
    try {
      const raw = await executeUpstashCommand(["HGET", A2A_TASKS_REDIS_KEY, String(taskId)]);
      if (raw) {
        const parsed = JSON.parse(raw);
        inMemoryA2aTasks.set(parsed.id, parsed);
        trimTaskCache();
        return parsed;
      }
    } catch {
      /* ignore corrupted task */
    }
  }
  return null;
}

/**
 * Verifies real liquid USDC balance on Base Mainnet (Chain ID 8453) via ERC-20 `balanceOf(address)`.
 */
export async function verifyBaseMainnetUsdcReserveOnChain(
  walletAddress,
  { rpcUrl = BASE_MAINNET_RPC_URL, fetchImpl = fetch, timeoutMs = 6000 } = {}
) {
  const checkedAt = new Date().toISOString();
  const normalized = String(walletAddress || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(normalized)) {
    return {
      verified: false,
      wallet: normalized || null,
      onChainLiquidUsdc: 0,
      checkedAt,
      reason: "Invalid EVM wallet address format; expected 0x followed by 40 hex characters.",
    };
  }

  const paddedAddress = normalized.slice(2).toLowerCase().padStart(64, "0");
  const callData = `0x70a08231${paddedAddress}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const resp = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_call",
        params: [{ to: BASE_MAINNET_USDC_ADDRESS, data: callData }, "latest"],
      }),
      signal: controller.signal,
    });
    if (!resp.ok) {
      return {
        verified: false,
        wallet: normalized,
        onChainLiquidUsdc: 0,
        checkedAt,
        reason: `Base Mainnet RPC returned HTTP ${resp.status}.`,
      };
    }
    const payload = await resp.json();
    if (payload?.error || typeof payload?.result !== "string" || !payload.result.startsWith("0x")) {
      return {
        verified: false,
        wallet: normalized,
        onChainLiquidUsdc: 0,
        checkedAt,
        reason: payload?.error?.message || "Unexpected Base Mainnet eth_call response.",
      };
    }
    const rawUnits = BigInt(payload.result === "0x" ? "0x0" : payload.result);
    const onChainLiquidUsdc = Number(rawUnits) / 1e6;
    return {
      verified: true,
      network: "base-mainnet",
      chainId: 8453,
      usdcContract: BASE_MAINNET_USDC_ADDRESS,
      wallet: normalized,
      rawUnits: rawUnits.toString(),
      onChainLiquidUsdc: Math.round(onChainLiquidUsdc * 1e6) / 1e6,
      checkedAt,
    };
  } catch (err) {
    return {
      verified: false,
      wallet: normalized,
      onChainLiquidUsdc: 0,
      checkedAt,
      reason: `Base Mainnet RPC lookup failed: ${err?.message || String(err)}`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export const A2A_SUPPORTED_SKILLS = Object.freeze([
  {
    id: "check_mcp_server_trust",
    name: "MCP Server Trust & Chameleon Security Check",
    description: "Probes a public HTTPS MCP server, computes SHA-256 tool fingerprints, checks prompt injection & chameleon drift.",
    tags: ["security", "mcp", "trust", "chameleon"],
  },
  {
    id: "inspect_veritas_8183_seal",
    name: "Inspect VERITAS-8183 1-3 Star Seal",
    description: "Returns certified seller star rating, 5-pillar Proof-of-Reserve breakdown, and anti-rug-pull hashes.",
    tags: ["notary", "veritas-8183", "reputation", "seal"],
  },
  {
    id: "discover_verified_stores",
    name: "Discover ERC-8004 Verified AI Stores",
    description: "Lists VERITAS-8183 certified stores filtered by minimum reputation score.",
    tags: ["discovery", "erc-8004", "marketplace"],
  },
  {
    id: "review_agent_skill_free",
    name: "Static Security Review for Agent SKILL.md",
    description: "Scans submitted SKILL.md and script files for credential exfiltration, shell sinks, and prompt injection.",
    tags: ["skill", "malware", "static-analysis"],
  },
  {
    id: "notarize_and_witness_a2a_deal",
    name: "Notarize & Witness Bilateral A2A Deal (Ed25519 Acta)",
    description: "Checks seller seal & buyer FinOps spend cap, and issues an Ed25519-signed VERITAS-8183 Notary Acta.",
    tags: ["a2a", "notary", "ed25519", "escrow"],
  },
  {
    id: "veritas_redteam_scorecard",
    name: "VERITAS Red Team 90 Privacy-Preserving Scorecard",
    description: "Returns the 90-scenario synthetic Red Team benchmark scorecard, 100% promise coverage matrix, and explicit limitations.",
    tags: ["benchmark", "red-team", "sigstore", "verification"],
  },
  {
    id: "sandbox_proof",
    name: "Live Isolated OS Subprocess & VM Sandbox Detonation Proof",
    description: "Runs live separate OS subprocess detonation proofs (obfuscated trojan, CPU bomb, chameleon MCP honeypot) with live container introspection.",
    tags: ["sandbox", "isolation", "honeypot"],
  },
]);

function extractIntentFromMessage(message = {}) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  let structured = null;
  const textChunks = [];
  for (const part of parts) {
    if (!part || typeof part !== "object") continue;
    if ((part.kind === "data" || part.type === "data") && part.data && typeof part.data === "object") {
      structured = part.data;
    } else if (typeof part.text === "string" && part.text.trim()) {
      textChunks.push(part.text.trim());
    }
  }
  const combinedText = textChunks.join("\n").trim();

  if (structured) {
    const action = String(structured.action || structured.skillId || structured.tool || "").trim();
    const args = structured.arguments || structured.params || structured;
    if (action) return { action, args, combinedText };
  }

  const lower = combinedText.toLowerCase();
  const urlMatch = combinedText.match(/https:\/\/[^\s"'<>]+/i);
  if (urlMatch && (/trust|check|audit|mcp|safe|verify/i.test(lower) || !lower.includes("seal"))) {
    return { action: "check_mcp_server_trust", args: { serverUrl: urlMatch[0] }, combinedText };
  }
  if (/red\s*team|benchmark|scorecard|90/i.test(lower)) {
    return { action: "veritas_redteam_scorecard", args: {}, combinedText };
  }
  if (/sandbox|honeypot|detonat/i.test(lower)) {
    return { action: "sandbox_proof", args: {}, combinedText };
  }
  if (/discover|stores|catalog|marketplace/i.test(lower)) {
    return { action: "discover_verified_stores", args: { minReputation: 0 }, combinedText };
  }
  if (/notarize|acta|witness|deal/i.test(lower)) {
    return { action: "notarize_and_witness_a2a_deal", args: {}, combinedText };
  }
  if (/skill/i.test(lower)) {
    return { action: "review_agent_skill_free", args: {}, combinedText };
  }
  return { action: "inspect_veritas_8183_seal", args: { targetId: "ALL" }, combinedText };
}

async function executeA2aSkillAction({ action, args, ledger, allowFreeNotaryPromo = false }) {
  switch (action) {
    case "check_mcp_server_trust": {
      if (!args?.serverUrl) {
        return {
          ok: true,
          action,
          hint: "Pass { action: 'check_mcp_server_trust', serverUrl: 'https://...' } in a data part or include an https:// MCP URL in text.",
        };
      }
      const probe = await probeMcpServerLive(args.serverUrl);
      return buildMcpTrustReport({ ledger, probe, mode: "FREE" });
    }
    case "inspect_veritas_8183_seal":
      return ledger.inspectVeritasSeal({
        targetId: args?.targetId || args?.storeId || "ALL",
        roleFilter: args?.roleFilter || "ALL",
      });
    case "discover_verified_stores":
      return ledger.discoverStoresErc8004({
        minReputation: Number(args?.minReputation || 0),
      });
    case "review_agent_skill_free":
      return reviewAgentSkillFree(Array.isArray(args?.files) ? { files: args.files } : {});
    case "notarize_and_witness_a2a_deal":
      return ledger.notarizeA2ADeal({
        serviceId: args?.serviceId || "x402-veritas-deal-witness-acta",
        buyerId: args?.buyerId || "external-a2a-buyer",
        sellerStoreId: args?.sellerStoreId || "trustgate-official-institutional",
        dealAmountUsdc: args?.dealAmountUsdc ?? 5.0,
        deliverableSha256: args?.deliverableSha256 || null,
        clientRatingOutOf5: args?.clientRatingOutOf5 ?? 5.0,
        clientReviewComment: args?.clientReviewComment || "Verified via native A2A JSON-RPC.",
        paymentTxHash: args?.paymentTxHash || null,
        requireOnChainPaymentProof: !allowFreeNotaryPromo || Boolean(args?.paymentTxHash),
        onChainVerificationResult: args?._onChainVerificationResult || null,
      });
    case "veritas_redteam_scorecard": {
      const { runVeritasRedTeamBenchmark } = await import("./veritasRedTeamBenchmark.js");
      return await runVeritasRedTeamBenchmark();
    }
    case "sandbox_proof":
      return await runLiveSandboxVerificationProof();
    default:
      return {
        ok: false,
        error: "UNKNOWN_A2A_ACTION",
        supportedActions: A2A_SUPPORTED_SKILLS.map((s) => s.id),
      };
  }
}

export async function handleA2aJsonRpc(rpcPayload, { ledger, baseUrl, allowFreeNotaryPromo = false } = {}) {
  const id = rpcPayload?.id ?? null;
  const method = String(rpcPayload?.method || "").trim();
  const params = rpcPayload?.params || {};

  if (!rpcPayload || rpcPayload.jsonrpc !== "2.0" || !method) {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid A2A JSON-RPC 2.0 request." },
    };
  }

  if (method === "agent/authenticatedExtendedCard") {
    return {
      jsonrpc: "2.0",
      id,
      result: ledger.getAgentCardManifest(baseUrl),
    };
  }

  if (method === "tasks/get") {
    const taskId = params.id || params.taskId;
    const task = await loadA2aTask(taskId);
    if (!task) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32001, message: `Task not found: ${taskId || "(missing id)"}` },
      };
    }
    return { jsonrpc: "2.0", id, result: task };
  }

  if (method === "tasks/cancel") {
    const taskId = params.id || params.taskId;
    const task = await loadA2aTask(taskId);
    if (!task) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32001, message: `Task not found: ${taskId || "(missing id)"}` },
      };
    }
    if (task.status?.state === "completed") {
      return { jsonrpc: "2.0", id, result: task };
    }
    task.status = { state: "canceled", timestamp: new Date().toISOString() };
    await persistA2aTask(task);
    return { jsonrpc: "2.0", id, result: task };
  }

  if (method === "message/send" || method === "tasks/send") {
    const taskId = params.id || `a2a-task-${crypto.randomUUID()}`;
    const contextId = params.contextId || params.sessionId || `a2a-ctx-${crypto.randomUUID().slice(0, 8)}`;
    const message = params.message || {};
    const { action, args } = extractIntentFromMessage(message);

    const output = await executeA2aSkillAction({
      action,
      args,
      ledger,
      allowFreeNotaryPromo,
    });

    const completedAt = new Date().toISOString();
    const task = {
      id: taskId,
      contextId,
      kind: "task",
      protocolVersion: A2A_PROTOCOL_VERSION,
      status: {
        state: output?.ok === false && output?.httpStatus === 402 ? "input-required" : "completed",
        timestamp: completedAt,
        message: {
          role: "agent",
          messageId: `msg-${crypto.randomUUID().slice(0, 12)}`,
          parts: [
            {
              kind: "text",
              text:
                output?.httpStatus === 402
                  ? `Payment required (${output.requiredAmountUsdc} USDC on Base Mainnet) to finalize ${action}.`
                  : `VERITAS-8183 executed A2A skill '${action}' cleanly.`,
            },
          ],
        },
      },
      artifacts: [
        {
          artifactId: `artifact-${action}-${Date.now()}`,
          name: action,
          parts: [
            {
              kind: "data",
              data: output,
            },
          ],
        },
      ],
      metadata: {
        action,
        provider: "io.github.adamgraymon/trustgate-erc8183-mcp",
        a2aEndpoint: `${baseUrl}/a2a`,
      },
    };

    await persistA2aTask(task);
    return { jsonrpc: "2.0", id, result: task };
  }

  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32601,
      message: `Unsupported A2A method '${method}'. Supported: message/send, tasks/send, tasks/get, tasks/cancel, agent/authenticatedExtendedCard.`,
    },
  };
}
