import { resolve } from 'node:path';
import { canonical, check, identifier, InputError, parseJson, readBounded } from '../contracts.js';
import { AuditPolicy, mergeVerdicts } from '../audit/policy.js';
import { analyze } from './analyze.js';
import { readReport, saveReport } from './archive.js';

const POLICY_LIMIT = 512 * 1024;
const EVIDENCE = new Set(['forbidden', 'required', 'context']);
const VERDICT_REASONS = new Set(['forbidden-path-observed', 'required-path-shortfall']);

async function loadPolicy(path) {
  const raw = await readBounded(resolve(path), POLICY_LIMIT);
  const document = parseJson(raw.toString('utf8'), '审计规则');
  return { document, policy: new AuditPolicy(document) };
}

export async function reviewCapture(manifestPath, policyPath, root, reviewRun) {
  identifier(reviewRun, '复审编号');
  const { document } = await loadPolicy(policyPath);
  const rederived = await analyze(manifestPath, { policy: document });
  let base;
  try {
    base = await readReport(root, rederived.run);
  } catch (error) {
    if (error && error.code === 'ENOENT') {
      throw new InputError('基准报告未归档：' + rederived.run);
    }
    throw error;
  }
  check(rederived.capture.sha256 === base.report.capture.sha256, '复审采集与基准归档不一致');
  check(canonical(rederived.images) === canonical(base.report.images), '复审执行件与基准归档不一致');
  const report = {
    ...rederived,
    run: reviewRun,
    review: {
      source: base.report.run,
      sourceDigest: base.digest,
      sourcePolicy: base.report.policy,
      policy: document,
    },
  };
  const saved = await saveReport(root, report);
  return { ...saved, source: base.report.run, verdict: report.verdict };
}

function gapsOf(episode) {
  return episode.reasons.filter(reason => !VERDICT_REASONS.has(reason));
}

function tallyVerdict(counts, minimum, gaps) {
  if ((counts.forbidden ?? 0) > 0) {
    return { verdict: 'violation', reasons: [...gaps, 'forbidden-path-observed'] };
  }
  if (gaps.length > 0) {
    return { verdict: 'incomplete', reasons: gaps };
  }
  if ((counts.required ?? 0) < minimum) {
    return { verdict: 'violation', reasons: ['required-path-shortfall'] };
  }
  return { verdict: 'pass', reasons: [] };
}

function reassessEpisode(episode, rule, reclassified, policy) {
  const identity = {
    instance: episode.instance,
    episode: episode.episode,
    firstSeq: episode.firstSeq,
    finalSeq: episode.finalSeq,
  };
  const outcome = (verdict, status, reasons, missing) => ({
    ...identity, verdict, status, reasons: [...reasons].sort(), missing,
  });
  const gaps = gapsOf(episode);
  if (reclassified.length === 0) {
    if ((episode.counts.forbidden ?? 0) > 0) {
      return outcome('violation', 'confirmed', [...gaps, 'forbidden-path-observed'], []);
    }
    if (gaps.length > 0) {
      return outcome('incomplete', 'pending', gaps, ['lost-records']);
    }
    const result = tallyVerdict(episode.counts, rule.minimum, []);
    return outcome(result.verdict, 'confirmed', result.reasons, []);
  }
  if (gaps.length > 0) {
    return outcome('incomplete', 'pending', gaps, ['lost-records']);
  }
  const complete = Object.entries(episode.counts)
    .every(([category, total]) => (episode.evidence[category]?.length ?? 0) === total);
  if (!complete) {
    return outcome('incomplete', 'pending', ['probe-detail-truncated'], ['capture']);
  }
  const tallies = {};
  for (const samples of Object.values(episode.evidence)) {
    for (const sample of samples) {
      const category = policy.classify(rule, { status: 'attributed', role: sample.role, symbols: sample.symbols });
      tallies[category] = (tallies[category] ?? 0) + 1;
    }
  }
  const unknown = Object.keys(tallies).filter(category => !EVIDENCE.has(category));
  const result = tallyVerdict(tallies, rule.minimum, unknown.sort());
  return outcome(result.verdict, 'confirmed', result.reasons, []);
}

function reassessStage(rule, baseStage, policy) {
  const key = rule.process + '/' + rule.phase;
  if (!baseStage) {
    return {
      stage: key,
      before: null,
      verdict: 'incomplete',
      status: 'pending',
      reasons: ['stage-not-covered'],
      missing: ['capture'],
      reclassified: [],
      episodes: [],
    };
  }
  const reclassified = [];
  for (const witness of baseStage.witnesses) {
    const next = policy.classify(rule, { status: 'attributed', role: witness.role, symbols: [witness.symbol] });
    if (next !== witness.category) {
      reclassified.push({ role: witness.role, symbol: witness.symbol, before: witness.category, after: next });
    }
  }
  reclassified.sort((a, b) => (a.role + '/' + a.symbol).localeCompare(b.role + '/' + b.symbol, 'en'));
  const episodes = baseStage.episodes.map(episode => reassessEpisode(episode, rule, reclassified, policy));
  const enough = baseStage.observedEpisodes >= rule.episodes;
  const firm = episodes.some(episode => episode.verdict === 'violation' && episode.status === 'confirmed');
  const confirmed = firm || (enough && episodes.every(episode => episode.status === 'confirmed'));
  const reasons = new Set(episodes.flatMap(episode => episode.reasons));
  const missing = new Set(episodes.flatMap(episode => episode.missing));
  if (!enough) {
    reasons.add('insufficient-episodes');
    missing.add('episodes');
  }
  return {
    stage: key,
    before: baseStage.verdict,
    verdict: mergeVerdicts([enough ? 'pass' : 'incomplete', ...episodes.map(episode => episode.verdict)]),
    status: confirmed ? 'confirmed' : 'pending',
    reasons: [...reasons].sort(),
    missing: confirmed ? [] : [...missing].sort(),
    reclassified,
    episodes,
  };
}

export function assessReport(base, policy) {
  const baseStages = new Map(base.report.stages.map(stage => [stage.process + '/' + stage.phase, stage]));
  const stages = policy.stages()
    .map(rule => reassessStage(rule, baseStages.get(rule.process + '/' + rule.phase), policy))
    .sort((a, b) => a.stage.localeCompare(b.stage, 'en'));
  const covered = new Set(stages.map(stage => stage.stage));
  const uncovered = base.report.stages
    .map(stage => stage.process + '/' + stage.phase)
    .filter(key => !covered.has(key))
    .sort()
    .map(key => ({ stage: key, before: baseStages.get(key).verdict }));
  return {
    basis: 'report',
    source: base.report.run,
    sourceDigest: base.digest,
    sourcePolicy: base.report.policy,
    policy: policy.identity(),
    verdict: mergeVerdicts(stages.map(stage => stage.verdict)),
    stages,
    uncovered,
  };
}

export async function reviewSummary(root, baseRun, policyPath) {
  const { policy } = await loadPolicy(policyPath);
  const base = await readReport(root, baseRun);
  return assessReport(base, policy);
}
