import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { cli, compile, fixturePolicy, prepare, temporary } from './rehearsal.js';

await temporary(async root => {
  compile(root);
  const archive = join(root, 'archive');
  const findings = {};
  const inputs = {};
  for (const mode of ['baseline', 'candidate', 'loss']) {
    const input = await prepare(root, mode);
    inputs[mode] = input;
    const saved = cli('analyze', input.manifest, archive);
    const again = cli('analyze', input.manifest, archive);
    assert.equal(saved.created, true);
    assert.deepEqual(again, { ...saved, created: false });
    findings[mode] = cli('show', archive, mode);
    const firstProbe = findings[mode].report.stages[0].episodes[0].evidence.required[0];
    const explanation = cli('explain', input.manifest, archive, mode, String(firstProbe.seq));
    assert.equal(explanation.events[0].attribution.status, 'attributed');
    assert.equal(explanation.events[0].attribution.symbols[0], 'provider_digest');
  }
  const improvement = cli('compare', archive, 'baseline', 'candidate');
  const missing = cli('compare', archive, 'candidate', 'loss');
  assert.equal(findings.baseline.report.verdict, 'violation');
  assert.equal(findings.candidate.report.verdict, 'pass');
  assert.equal(findings.loss.report.verdict, 'incomplete');
  assert.equal(improvement.stages.find(stage => stage.stage === 'worker/seal').disposition, 'resolved');
  assert.equal(missing.stages.find(stage => stage.stage === 'worker/seal').disposition, 'not-comparable');

  // 工况一：同一执行路径下提高命中门槛
  const raised = await fixturePolicy();
  raised.id = 'rehearsal-2027';
  raised.stages[1].minimum = 2;
  const policyPath = join(root, 'raised-policy.json');
  await writeFile(policyPath, JSON.stringify(raised, null, 2));
  const resigned = await prepare(root, 'candidate', 'candidate-raised', raised);
  cli('analyze', resigned.manifest, archive);
  const review = cli('review', inputs.candidate.manifest, policyPath, archive, 'candidate-reviewed');
  assert.equal(review.source, 'candidate');
  assert.equal(review.verdict, 'violation');
  const ruleOnly = cli('compare', archive, 'candidate', 'candidate-raised', 'candidate-reviewed');
  const sealRule = ruleOnly.stages.find(stage => stage.stage === 'worker/seal');
  assert.equal(sealRule.before, 'pass');
  assert.equal(sealRule.reviewed, 'violation');
  assert.equal(sealRule.after, 'violation');
  assert.equal(sealRule.attribution, 'rules');
  assert.equal(sealRule.execution.disposition, 'stable');
  assert.equal(sealRule.rules.requiredHitsBefore, 1);
  assert.equal(sealRule.rules.requiredHitsAfter, 2);
  assert.equal(ruleOnly.stages.find(stage => stage.stage === 'worker/negotiate').attribution, 'none');

  // 工况二：同一门槛下更换执行件
  const swapped = await prepare(root, 'baseline', 'baseline-raised', raised);
  cli('analyze', swapped.manifest, archive);
  const both = cli('compare', archive, 'candidate', 'baseline-raised', 'candidate-reviewed');
  const sealBoth = both.stages.find(stage => stage.stage === 'worker/seal');
  assert.equal(sealBoth.attribution, 'both');
  assert.equal(sealBoth.execution.disposition, 'rerouted');
  const added = sealBoth.execution.newWitnesses.find(item => item.role === 'legacy');
  assert.equal(added.symbol, 'provider_digest');
  assert.equal(added.category, 'forbidden');
  const legacyBuild = both.candidate.images.find(image => image.role === 'legacy').identity;
  assert.deepEqual(added.images, [legacyBuild]);
  const candidateBuild = both.baseline.images.find(image => image.role === 'candidate').identity;
  assert.deepEqual(sealBoth.execution.unobservedWitnesses[0].images, [candidateBuild]);

  // 仅凭归档摘要复审：可确认的阶段直接出具判断
  const summary = cli('review', '--summary', archive, 'candidate', policyPath);
  const sealSummary = summary.stages.find(stage => stage.stage === 'worker/seal');
  assert.equal(sealSummary.status, 'confirmed');
  assert.equal(sealSummary.verdict, 'violation');
  assert.equal(summary.stages.find(stage => stage.stage === 'worker/negotiate').status, 'confirmed');

  // 原先的归档与复审归档均可按原材料复核
  const reviewedReport = cli('show', archive, 'candidate-reviewed');
  const reviewedProbe = reviewedReport.report.stages.find(stage => stage.phase === 'seal').episodes[0].evidence.required[0];
  const reviewExplained = cli('explain', inputs.candidate.manifest, archive, 'candidate-reviewed', String(reviewedProbe.seq));
  assert.equal(reviewExplained.reportDigest, reviewedReport.digest);

  console.log(JSON.stringify({
    runs: Object.fromEntries(Object.entries(findings).map(([name, data]) => [name, data.report.verdict])),
    improvedStage: 'worker/seal',
    verifiedProbeSymbol: 'provider_digest',
    raisedThreshold: { review: review.verdict, attribution: sealRule.attribution },
    swappedBuild: { attribution: sealBoth.attribution, reroutedPath: added.role + '/' + added.symbol },
  }, null, 2));
});
