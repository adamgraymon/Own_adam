import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { runVeritasRedTeamBenchmark } from "../src/veritasRedTeamBenchmark.js";

test("VERITAS Red Team 90: executes all 90 synthetic scenarios with 100% promise coverage and 0% canary leak", async () => {
  const scorecard = await runVeritasRedTeamBenchmark({ forceRefresh: true });

  assert.equal(scorecard.summary.totalScenarios, 90);
  assert.equal(scorecard.privacyGuarantee.usesRealClientData, false);
  assert.equal(scorecard.privacyGuarantee.usesSyntheticCanariesOnly, true);
  assert.equal(scorecard.privacyGuarantee.readsHostCredentials, false);
  assert.equal(scorecard.privacyGuarantee.rawCanaryLeakDetected, false);

  const failed = scorecard.scenarios.filter((s) => !s.passed);
  assert.deepEqual(
    failed,
    [],
    `Expected 0 failed Red Team scenarios, got ${failed.length}: ${failed.map((f) => `${f.id}(${f.detail})`).join(", ")}`
  );

  assert.equal(scorecard.ok, true);
  assert.equal(scorecard.summary.passedCount, 90);
  assert.equal(scorecard.summary.failedCount, 0);
  assert.equal(scorecard.summary.adversarialAttacks.detectionRatePct, 100);
  assert.equal(scorecard.summary.adversarialAttacks.falseNegativeRatePct, 0);
  assert.equal(scorecard.summary.benignControls.falsePositiveRatePct, 0);
  assert.equal(scorecard.summary.functionalPromiseCoverage.coveragePct, 100);
  assert.ok(scorecard.knownLimitationsNotClaimed.length >= 5);

  const { ok, executedAt, durationMs, scorecardSha256, servedFromCache, ...canonicalBody } = scorecard;
  const recomputed = crypto.createHash("sha256").update(JSON.stringify(canonicalBody), "utf8").digest("hex");
  assert.equal(scorecardSha256, recomputed);
});
