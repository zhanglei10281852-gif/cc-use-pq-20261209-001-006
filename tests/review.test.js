import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AuditPolicy } from '../src/audit/policy.js';
import { assessReport } from '../src/dossier/review.js';

function probe(seq, role, symbols) {
  return {
    seq, pc: '7f0000001040', status: 'attributed', mapId: 'code',
    image: 'abcdef0123', fileOffset: '3040', role, virtual: '1040', symbols,
  };
}

function episodeRow(overrides = {}) {
  return {
    process: 'api', instance: '6.1', tid: 55, phase: 'protect', episode: 'a',
    firstSeq: 2, finalSeq: 9, verdict: 'pass', reasons: [],
    counts: { required: 2, context: 1 },
    evidence: {
      required: [probe(3, 'candidate', ['sign']), probe(5, 'candidate', ['sign'])],
      context: [probe(7, 'candidate', ['trace_hook'])],
    },
    ...overrides,
  };
}

function baseEnvelope(stages) {
  return {
    digest: 'f'.repeat(64),
    report: {
      run: 'signed-off',
      policy: { id: 'rules-2026', sha256: 'a'.repeat(64) },
      verdict: 'pass',
      stages,
    },
  };
}

function stageRow(overrides = {}) {
  return {
    process: 'api', phase: 'protect', minimumEpisodes: 1, minimum: 2, observedEpisodes: 1,
    verdict: 'pass',
    episodes: [episodeRow()],
    witnesses: [
      { role: 'candidate', symbol: 'sign', category: 'required' },
      { role: 'candidate', symbol: 'trace_hook', category: 'context' },
    ],
    ...overrides,
  };
}

function policy(stageOverrides) {
  return new AuditPolicy({
    id: 'rules-2027',
    stages: [{
      process: 'api', phase: 'protect', episodes: 1, minimum: 2,
      required: [{ role: 'candidate', symbol: 'sign' }],
      forbidden: [],
      context: [{ role: 'candidate', symbol: 'trace_hook' }],
      ...stageOverrides,
    }],
  });
}

test('raised thresholds are rejudged exactly from archived counts', () => {
  const base = baseEnvelope([stageRow()]);
  const raised = assessReport(base, policy({ minimum: 3 }));
  const stage = raised.stages[0];
  assert.equal(stage.before, 'pass');
  assert.equal(stage.verdict, 'violation');
  assert.equal(stage.status, 'confirmed');
  assert.deepEqual(stage.missing, []);
  assert.deepEqual(stage.episodes[0].reasons, ['required-path-shortfall']);
  assert.equal(raised.verdict, 'violation');
  const kept = assessReport(base, policy({}));
  assert.equal(kept.stages[0].status, 'confirmed');
  assert.equal(kept.stages[0].verdict, 'pass');
});

test('background calls promoted to key evidence are recounted probe by probe', () => {
  const base = baseEnvelope([stageRow()]);
  const promoted = policy({
    minimum: 3,
    required: [{ role: 'candidate', symbol: 'sign' }, { role: 'candidate', symbol: 'trace_hook' }],
    context: [],
  });
  const stage = assessReport(base, promoted).stages[0];
  assert.deepEqual(stage.reclassified, [
    { role: 'candidate', symbol: 'trace_hook', before: 'context', after: 'required' },
  ]);
  assert.equal(stage.verdict, 'pass');
  assert.equal(stage.status, 'confirmed');
  const short = assessReport(base, policy({
    minimum: 4,
    required: [{ role: 'candidate', symbol: 'sign' }, { role: 'candidate', symbol: 'trace_hook' }],
    context: [],
  })).stages[0];
  assert.equal(short.verdict, 'violation');
  assert.equal(short.status, 'confirmed');
});

test('truncated probe samples stay pending and name the missing input', () => {
  const crowded = episodeRow({
    counts: { required: 2, context: 25 },
    evidence: {
      required: [probe(3, 'candidate', ['sign']), probe(5, 'candidate', ['sign'])],
      context: Array.from({ length: 20 }, (_, index) => probe(10 + index, 'candidate', ['trace_hook'])),
    },
  });
  const base = baseEnvelope([stageRow({ episodes: [crowded] })]);
  const promoted = policy({
    minimum: 3,
    required: [{ role: 'candidate', symbol: 'sign' }, { role: 'candidate', symbol: 'trace_hook' }],
    context: [],
  });
  const stage = assessReport(base, promoted).stages[0];
  assert.equal(stage.verdict, 'incomplete');
  assert.equal(stage.status, 'pending');
  assert.deepEqual(stage.missing, ['capture']);
  assert.deepEqual(stage.episodes[0].reasons, ['probe-detail-truncated']);
});

test('capture gaps and uncovered stages stay pending with their own missing inputs', () => {
  const gapped = episodeRow({
    verdict: 'incomplete',
    reasons: ['loss-probes'],
    counts: { required: 1 },
    evidence: { required: [probe(3, 'candidate', ['sign'])] },
  });
  const base = baseEnvelope([
    stageRow({ verdict: 'incomplete', episodes: [gapped] }),
    stageRow({ phase: 'retire', episodes: [], observedEpisodes: 0, witnesses: [] }),
  ]);
  const widened = new AuditPolicy({
    id: 'rules-2027',
    stages: [
      {
        process: 'api', phase: 'protect', episodes: 1, minimum: 2,
        required: [{ role: 'candidate', symbol: 'sign' }], forbidden: [], context: [],
      },
      {
        process: 'api', phase: 'onboard', episodes: 1, minimum: 1,
        required: [{ role: 'candidate', symbol: 'sign' }], forbidden: [], context: [],
      },
    ],
  });
  const result = assessReport(base, widened);
  const protect = result.stages.find(stage => stage.stage === 'api/protect');
  assert.equal(protect.status, 'pending');
  assert.deepEqual(protect.missing, ['lost-records']);
  assert.deepEqual(protect.episodes[0].reasons, ['loss-probes']);
  const onboard = result.stages.find(stage => stage.stage === 'api/onboard');
  assert.equal(onboard.status, 'pending');
  assert.deepEqual(onboard.missing, ['capture']);
  assert.deepEqual(onboard.reasons, ['stage-not-covered']);
  assert.deepEqual(result.uncovered, [{ stage: 'api/retire', before: 'pass' }]);
});

test('confirmed forbidden hits keep their violation despite gaps', () => {
  const hit = episodeRow({
    verdict: 'violation',
    reasons: ['forbidden-path-observed', 'loss-probes'],
    counts: { forbidden: 1, required: 1 },
    evidence: {
      forbidden: [probe(4, 'legacy', ['sign'])],
      required: [probe(3, 'candidate', ['sign'])],
    },
  });
  const base = baseEnvelope([stageRow({
    verdict: 'violation',
    episodes: [hit],
    witnesses: [
      { role: 'candidate', symbol: 'sign', category: 'required' },
      { role: 'legacy', symbol: 'sign', category: 'forbidden' },
    ],
  })]);
  const widened = policy({
    required: [{ role: 'candidate', symbol: 'sign' }],
    forbidden: [{ role: 'legacy', symbol: 'sign' }],
    context: [],
  });
  const stage = assessReport(base, widened).stages[0];
  assert.equal(stage.verdict, 'violation');
  assert.equal(stage.status, 'confirmed');
  assert.deepEqual(stage.episodes[0].reasons, ['forbidden-path-observed', 'loss-probes']);
});

test('missing stage executions and short episode counts are reported as pending', () => {
  const base = baseEnvelope([stageRow({ observedEpisodes: 0, episodes: [], witnesses: [] })]);
  const result = assessReport(base, policy({ episodes: 2 }));
  const stage = result.stages[0];
  assert.equal(stage.verdict, 'incomplete');
  assert.equal(stage.status, 'pending');
  assert.deepEqual(stage.missing, ['episodes']);
  assert.deepEqual(stage.reasons, ['insufficient-episodes']);
});
