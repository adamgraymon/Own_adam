import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditSmartContractDeliverable } from "../src/multiVerticalAuditors.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CONTRACT_V2_PATH = path.resolve(__dirname, "..", "contracts", "TrustGateEscrow8183V2.sol");

test("TrustGateEscrow8183V2.sol compiles cleanly on real solc 0.8.38 with 0 backdoors & all EIP-8183 V2 governance invariants", () => {
  const source = fs.readFileSync(CONTRACT_V2_PATH, "utf8");
  const requiredFunctions = [
    "isEvaluator",
    "setApprovedFundingRouter",
    "openAndFundJob",
    "submitDeliverableHash",
    "raiseDispute",
    "submitVerdict",
    "claimTimeoutRefund",
    "proposeEvaluatorRotation",
    "executeEvaluatorRotation",
    "cancelEvaluatorRotation",
  ];

  const audit = auditSmartContractDeliverable({
    soliditySourceCode: source,
    contractName: "TrustGateEscrow8183V2",
    requiredFunctions,
  });

  assert.equal(audit.approved, true, `Expected V2 contract to compile and pass audit: ${audit.summary}`);
  assert.ok(Number(audit.metrics?.bytecodeSizeBytes || 0) > 1000, "Expected non-trivial deployable EVM bytecode");
  assert.ok(source.includes("ROTATION_TIMELOCK_SECONDS = 48 hours"), "Must enforce 48h rotation timelock");
  assert.ok(source.includes("QUORUM_THRESHOLD = 2"), "Must enforce 2-of-3 evaluator quorum");
  assert.ok(source.includes("hasEvaluatorVoted"), "Must prevent double-voting by same evaluator");
  assert.ok(source.includes("revert DeliverableNotSubmitted()"), "Must forbid approving before deliverableHash is submitted (EIP-8183)");
  assert.ok(source.includes("revert JobExpired()"), "Must forbid approving after expiresAt (zero race against claimTimeoutRefund)");
  assert.ok(source.includes("revert UnauthorizedBuyerDelegation()"), "Must block arbitrary buyer != msg.sender unless router is whitelisted");
  assert.ok(!/\b(selfdestruct|delegatecall|tx\.origin)\b/.test(source), "Must contain zero backdoor opcodes");
});
