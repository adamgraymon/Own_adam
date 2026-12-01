import fs from "node:fs/promises";
import path from "node:path";
import { runVeritasRedTeamBenchmark } from "../src/veritasRedTeamBenchmark.js";

const outFile = process.argv[2] || "benchmark-scorecard.json";

const scorecard = await runVeritasRedTeamBenchmark({ forceRefresh: true });
await fs.writeFile(path.resolve(outFile), JSON.stringify(scorecard, null, 2) + "\n", "utf8");

console.log("=== VERITAS-8183 RED TEAM 90 BENCHMARK SCORECARD ===");
console.log(`Target Version     : ${scorecard.targetServerVersion}`);
console.log(`Total Scenarios    : ${scorecard.summary.totalScenarios}`);
console.log(`Passed / Failed    : ${scorecard.summary.passedCount} / ${scorecard.summary.failedCount} (${scorecard.summary.passRatePct}%)`);
console.log(
  `Adversarial Attacks: ${scorecard.summary.adversarialAttacks.truePositives}/${scorecard.summary.adversarialAttacks.total} detected (TPR ${scorecard.summary.adversarialAttacks.detectionRatePct}%, FNR ${scorecard.summary.adversarialAttacks.falseNegativeRatePct}%)`
);
console.log(
  `Benign Controls    : ${scorecard.summary.benignControls.trueNegatives}/${scorecard.summary.benignControls.total} clean (FPR ${scorecard.summary.benignControls.falsePositiveRatePct}%)`
);
console.log(
  `Promise Coverage   : ${scorecard.summary.functionalPromiseCoverage.verifiedPromises}/${scorecard.summary.functionalPromiseCoverage.totalDocumentedPromises} (${scorecard.summary.functionalPromiseCoverage.coveragePct}%)`
);
console.log(`Canary Secret Leak : ${scorecard.privacyGuarantee.rawCanaryLeakDetected}`);
console.log(`Duration           : ${scorecard.durationMs} ms`);
console.log(`Scorecard SHA-256  : ${scorecard.scorecardSha256}`);
console.log(`Written To         : ${path.resolve(outFile)}`);

if (!scorecard.ok) {
  console.error("\nFAILED SCENARIOS:");
  for (const s of scorecard.scenarios.filter((x) => !x.passed)) {
    console.error(` - ${s.id} [${s.category}]: ${s.title} (${s.detail})`);
  }
  process.exit(1);
}
