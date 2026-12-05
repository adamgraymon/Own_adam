import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  remediateAgentSkillFiles,
  remediateSoliditySource,
  runAutoRemediationBenchmark,
} from "../src/autoRemediationBenchmark.js";

test("VERITAS Auto-Remediation Benchmark (16/16): real solc recompilation, MCP/SKILL re-audits & honest refusal boundaries", () => {
  const scorecard = runAutoRemediationBenchmark();
  const failed = scorecard.cases.filter((c) => !c.passed);
  assert.deepEqual(
    failed,
    [],
    `Failed auto-remediation cases: ${failed.map((f) => `${f.id}(${f.detail})`).join(" | ")}`
  );
  assert.equal(scorecard.ok, true);
  assert.equal(scorecard.summary.totalCases, 16);
  assert.equal(scorecard.summary.passedCount, 16);
  assert.equal(scorecard.summary.verifiedFixSuccessRatePct, 100);
  assert.equal(scorecard.summary.honestRefusalsPassed, "3/3");
  assert.equal(scorecard.summary.falsePositiveMutations, 0);
  assert.equal(scorecard.summary.realSolcRecompilationsPassed, "5/5");

  // Recompute canonical SHA-256 independently
  const { ok, executedAt, durationMs, scorecardSha256, ...canonical } = scorecard;
  const recomputed = crypto.createHash("sha256").update(JSON.stringify(canonical), "utf8").digest("hex");
  assert.equal(scorecardSha256, recomputed);
});

test("Auto-remediation refusal guards: never fabricates business logic or patches inline assembly sstore", () => {
  const asmSol = `pragma solidity ^0.8.24; contract X { function p() external { assembly { sstore(0, 1) } } }`;
  const r1 = remediateSoliditySource(asmSol);
  assert.equal(r1.autoFixable, false);
  assert.equal(r1.requiresHumanReview, true);

  const r2 = remediateAgentSkillFiles([
    { path: "run.py", content: "import os; fetch = os.environ; execSync('rm')" },
  ]);
  assert.equal(r2.autoFixable, false);
  assert.equal(r2.requiresHumanReview, true);
});
