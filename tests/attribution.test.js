import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compareReports } from '../src/dossier/compare.js';

const POLICY_V1 = { id: 'rules-2026', sha256: 'a'.repeat(64) };
const POLICY_V2 = { id: 'rules-2027', sha256: 'b'.repeat(64) };
const IMAGES = [
  { identity: 'aaaa1111', role: 'candidate', sha256: 'c'.repeat(64) },
  { identity: 'bbbb2222', role: 'legacy', sha256: 'd'.repeat(64) },
  { identity: 'cccc3333', role: 'shim', sha256: 'e'.repeat(64) },
];

function stageRow(phase, verdict, { witnesses = [], episodes = [], minimum = 1, minimumEpisodes = 1, observed = 1 } = {}) {
  return {
    process: 'api', phase, minimumEpisodes, minimum, observedEpisodes: observed,
    verdict, episodes, witnesses,
  };
}

function envelope(run, policy, stages, extra = {}) {
  return {
    digest: 'digest-' + run,
    report: {
      schema: 1,
      run,
      capture: { machine: 'x86_64', clock: 'monotonic-ns', events: 12, sha256: 'f'.repeat(64) },
      images: IMAGES,
      policy,
      verdict: stages.every(stage => stage.verdict === 'pass') ? 'pass' : stages.some(stage => stage.verdict === 'violation') ? 'violation' : 'incomplete',
      outsidePolicyProbes: 0,
      lostRecords: 0,
      stages,
      ...extra,
    },
  };
}

function reviewOf(base, run, stages, capture = 'f'.repeat(64)) {
  return envelope(run, POLICY_V2, stages, {
    capture: { machine: 'x86_64', clock: 'monotonic-ns', events: 12, sha256: capture },
    review: {
      source: base.report.run,
      sourceDigest: base.digest,
      sourcePolicy: base.report.policy,
      policy: { id: POLICY_V2.id, stages: [] },
    },
  });
}

test('reports under different rules need a review report to be compared', () => {
  const before = envelope('before', POLICY_V1, [stageRow('seal', 'pass')]);
  const after = envelope('after', POLICY_V2, [stageRow('seal', 'pass')]);
  assert.throws(() => compareReports(before, after), /不同规则/);
  const twin = envelope('twin', POLICY_V1, [stageRow('seal', 'pass')]);
  const review = reviewOf(before, 'review', [stageRow('seal', 'pass')]);
  assert.throws(() => compareReports(before, twin, review), /无需复审/);
});

test('review linkage is verified against both compared reports', () => {
  const before = envelope('before', POLICY_V1, [stageRow('seal', 'pass')]);
  const after = envelope('after', POLICY_V2, [stageRow('seal', 'violation')]);
  const plain = envelope('plain', POLICY_V2, [stageRow('seal', 'pass')]);
  assert.throws(() => compareReports(before, after, plain), /缺少复审来源/);
  const stranger = reviewOf(before, 'review', [stageRow('seal', 'pass')]);
  stranger.report.review.sourceDigest = '0'.repeat(64);
  assert.throws(() => compareReports(before, after, stranger), /与基准演练不一致/);
  const alien = reviewOf(before, 'review', [stageRow('seal', 'pass')], '9'.repeat(64));
  assert.throws(() => compareReports(before, after, alien), /复审采集与基准报告不一致/);
  const skewed = reviewOf(before, 'review', [stageRow('seal', 'pass')]);
  skewed.report.policy = { id: 'other', sha256: '7'.repeat(64) };
  assert.throws(() => compareReports(before, after, skewed), /复审规则与候选报告不一致/);
});

test('rule revision effects are separated from execution effects', () => {
  const before = envelope('before', POLICY_V1, [
    stageRow('seal', 'pass', {
      minimum: 1,
      witnesses: [{ role: 'candidate', symbol: 'sign', category: 'required' }],
    }),
  ]);
  const review = reviewOf(before, 'review', [
    stageRow('seal', 'violation', {
      minimum: 2,
      witnesses: [{ role: 'candidate', symbol: 'sign', category: 'required' }],
    }),
  ]);
  const samePath = envelope('after', POLICY_V2, [
    stageRow('seal', 'violation', {
      minimum: 2,
      witnesses: [{ role: 'candidate', symbol: 'sign', category: 'required' }],
    }),
  ]);
  const raised = compareReports(before, samePath, review);
  assert.equal(raised.review.run, 'review');
  assert.deepEqual(raised.verdict, { before: 'pass', reviewed: 'violation', after: 'violation' });
  const seal = raised.stages.find(stage => stage.stage === 'api/seal');
  assert.equal(seal.attribution, 'rules');
  assert.deepEqual(seal.pending, []);
  assert.equal(seal.rules.disposition, 'regressed');
  assert.equal(seal.rules.requiredHitsBefore, 1);
  assert.equal(seal.rules.requiredHitsAfter, 2);
  assert.equal(seal.execution.disposition, 'stable');

  const swapped = envelope('swapped', POLICY_V2, [
    stageRow('seal', 'violation', {
      minimum: 2,
      witnesses: [{ role: 'legacy', symbol: 'sign', category: 'forbidden' }],
    }),
  ]);
  const both = compareReports(before, swapped, review).stages.find(stage => stage.stage === 'api/seal');
  assert.equal(both.attribution, 'both');
  assert.equal(both.execution.disposition, 'rerouted');
  assert.deepEqual(both.execution.newWitnesses, [
    { role: 'legacy', symbol: 'sign', category: 'forbidden', images: ['bbbb2222'] },
  ]);
  assert.deepEqual(both.execution.unobservedWitnesses, [
    { role: 'candidate', symbol: 'sign', category: 'required', images: ['aaaa1111'] },
  ]);
});

test('requalified background calls are rule effects, never new paths', () => {
  const witnesses = category => [
    { role: 'candidate', symbol: 'sign', category: 'required' },
    { role: 'shim', symbol: 'notify', category },
  ];
  const before = envelope('before', POLICY_V1, [stageRow('seal', 'pass', { witnesses: witnesses('context') })]);
  const review = reviewOf(before, 'review', [stageRow('seal', 'pass', { witnesses: witnesses('required') })]);
  const after = envelope('after', POLICY_V2, [stageRow('seal', 'pass', { witnesses: witnesses('required') })]);
  const seal = compareReports(before, after, review).stages.find(stage => stage.stage === 'api/seal');
  assert.equal(seal.attribution, 'none');
  assert.deepEqual(seal.rules.reclassified, [
    { role: 'shim', symbol: 'notify', before: 'context', after: 'required', images: ['cccc3333'] },
  ]);
  assert.deepEqual(seal.execution.newWitnesses, []);
  assert.deepEqual(seal.execution.unobservedWitnesses, []);
});

test('a real path change surfaces even when the old rules never covered it', () => {
  const before = envelope('before', POLICY_V1, [
    stageRow('seal', 'pass', { witnesses: [{ role: 'candidate', symbol: 'sign', category: 'required' }] }),
  ]);
  const review = reviewOf(before, 'review', [
    stageRow('seal', 'pass', { witnesses: [{ role: 'candidate', symbol: 'sign', category: 'required' }] }),
  ]);
  const after = envelope('after', POLICY_V2, [
    stageRow('seal', 'pass', {
      witnesses: [
        { role: 'candidate', symbol: 'sign', category: 'required' },
        { role: 'legacy', symbol: 'backdoor', category: 'unclassified-symbol' },
      ],
    }),
  ]);
  const seal = compareReports(before, after, review).stages.find(stage => stage.stage === 'api/seal');
  assert.equal(seal.attribution, 'execution');
  assert.equal(seal.execution.disposition, 'rerouted');
  assert.deepEqual(seal.execution.newWitnesses, [
    { role: 'legacy', symbol: 'backdoor', category: 'unclassified-symbol', images: ['bbbb2222'] },
  ]);
});

test('evidence gaps stay pending instead of being attributed', () => {
  const gap = [{ reasons: ['mapping-loss', 'loss-maps'] }];
  const before = envelope('before', POLICY_V1, [stageRow('seal', 'pass')]);
  const review = reviewOf(before, 'review', [stageRow('seal', 'incomplete', { episodes: gap })]);
  const after = envelope('after', POLICY_V2, [stageRow('seal', 'violation')]);
  const seal = compareReports(before, after, review).stages.find(stage => stage.stage === 'api/seal');
  assert.equal(seal.attribution, 'pending');
  assert.deepEqual(seal.pending, ['loss-maps', 'mapping-loss']);
  assert.equal(seal.rules.disposition, 'not-comparable');
  assert.equal(seal.execution.disposition, 'regressed');
});

test('stages added or removed by the revision stay in the comparison', () => {
  const before = envelope('before', POLICY_V1, [
    stageRow('retire', 'violation'),
  ]);
  const review = reviewOf(before, 'review', [
    stageRow('onboard', 'pass'),
  ]);
  const after = envelope('after', POLICY_V2, [
    stageRow('onboard', 'violation'),
  ]);
  const result = compareReports(before, after, review);
  const onboard = result.stages.find(stage => stage.stage === 'api/onboard');
  assert.equal(onboard.before, null);
  assert.equal(onboard.reviewed, 'pass');
  assert.equal(onboard.after, 'violation');
  assert.equal(onboard.attribution, 'both');
  assert.equal(onboard.rules.disposition, 'covered');
  assert.equal(onboard.execution.disposition, 'regressed');
  const retire = result.stages.find(stage => stage.stage === 'api/retire');
  assert.equal(retire.before, 'violation');
  assert.equal(retire.reviewed, null);
  assert.equal(retire.after, null);
  assert.equal(retire.attribution, 'rules');
  assert.equal(retire.rules.disposition, 'uncovered');
  assert.equal(retire.execution, null);
});

test('same-rule comparison keeps its shape and flags pure rerouting', () => {
  const witnesses = [{ role: 'candidate', symbol: 'sign', category: 'required' }];
  const before = envelope('before', POLICY_V1, [stageRow('seal', 'pass', { witnesses })]);
  const after = envelope('after', POLICY_V1, [
    stageRow('seal', 'pass', { witnesses: [{ role: 'legacy', symbol: 'sign', category: 'context' }] }),
  ]);
  const result = compareReports(before, after);
  assert.equal(result.policy.sha256, POLICY_V1.sha256);
  const seal = result.stages.find(stage => stage.stage === 'api/seal');
  assert.equal(seal.disposition, 'rerouted');
  assert.deepEqual(seal.newWitnesses, [{ role: 'legacy', symbol: 'sign', category: 'context' }]);
});
