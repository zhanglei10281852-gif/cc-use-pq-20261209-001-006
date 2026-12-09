import { check, unique } from '../contracts.js';

function stageKey(stage) {
  return stage.process + '/' + stage.phase;
}

function stageIndex(report) {
  return unique(report.stages, stageKey, '归档覆盖阶段');
}

function symbols(stage) {
  return unique(stage.witnesses, item => JSON.stringify([item.role, item.symbol, item.category]), '路径观察');
}

function difference(before, after) {
  return Array.from(before.keys()).filter(key => !after.has(key)).sort().map(key => before.get(key));
}

function uncertainties(stage) {
  return Array.from(new Set(stage.episodes.flatMap(episode => episode.reasons)
    .filter(reason => reason !== 'forbidden-path-observed' && reason !== 'required-path-shortfall'))).sort();
}

function compareStage(key, before, after) {
  const oldSymbols = symbols(before);
  const newSymbols = symbols(after);
  const change = {
    stage: key,
    before: before.verdict,
    after: after.verdict,
    episodesBefore: before.observedEpisodes,
    episodesAfter: after.observedEpisodes,
    uncertaintyBefore: uncertainties(before),
    uncertaintyAfter: uncertainties(after),
    newWitnesses: difference(newSymbols, oldSymbols),
    unobservedWitnesses: difference(oldSymbols, newSymbols),
  };
  if (after.verdict === 'violation' && before.verdict !== 'violation') {
    return { ...change, disposition: 'regressed' };
  }
  if (after.verdict === 'pass' && before.verdict !== 'pass') {
    return { ...change, disposition: 'resolved' };
  }
  if (after.verdict === 'incomplete' || before.verdict === 'incomplete') {
    return { ...change, disposition: 'not-comparable' };
  }
  if (change.newWitnesses.length > 0 || change.unobservedWitnesses.length > 0) {
    return { ...change, disposition: 'rerouted' };
  }
  return { ...change, disposition: 'stable' };
}

function roleImages(report) {
  const images = new Map();
  for (const image of report.images) {
    if (!images.has(image.role)) {
      images.set(image.role, []);
    }
    images.get(image.role).push(image.identity);
  }
  for (const identities of images.values()) {
    identities.sort();
  }
  return images;
}

function withImages(witnesses, images) {
  return witnesses.map(item => ({ ...item, images: images.get(item.role) ?? [] }));
}

function reclassified(before, after, images) {
  const previous = new Map(before.witnesses.map(item => [item.role + '/' + item.symbol, item.category]));
  const rows = [];
  for (const item of after.witnesses) {
    const earlier = previous.get(item.role + '/' + item.symbol);
    if (earlier !== undefined && earlier !== item.category) {
      rows.push({
        role: item.role,
        symbol: item.symbol,
        before: earlier,
        after: item.category,
        images: images.get(item.role) ?? [],
      });
    }
  }
  return rows.sort((a, b) => (a.role + '/' + a.symbol).localeCompare(b.role + '/' + b.symbol, 'en'));
}

function rulesLeg(baseStage, reviewStage, images) {
  const leg = {
    disposition: null,
    episodesBefore: baseStage?.observedEpisodes ?? null,
    episodesAfter: reviewStage?.observedEpisodes ?? null,
    minimumEpisodesBefore: baseStage?.minimumEpisodes ?? null,
    minimumEpisodesAfter: reviewStage?.minimumEpisodes ?? null,
    requiredHitsBefore: baseStage?.minimum ?? null,
    requiredHitsAfter: reviewStage?.minimum ?? null,
    reclassified: [],
    uncertaintyBefore: baseStage ? uncertainties(baseStage) : [],
    uncertaintyAfter: reviewStage ? uncertainties(reviewStage) : [],
  };
  if (!baseStage) {
    return { ...leg, disposition: 'covered' };
  }
  if (!reviewStage) {
    return { ...leg, disposition: 'uncovered' };
  }
  let disposition = 'stable';
  if (reviewStage.verdict === 'violation' && baseStage.verdict !== 'violation') {
    disposition = 'regressed';
  } else if (reviewStage.verdict === 'pass' && baseStage.verdict !== 'pass') {
    disposition = 'resolved';
  } else if (baseStage.verdict === 'incomplete' || reviewStage.verdict === 'incomplete') {
    disposition = 'not-comparable';
  }
  return { ...leg, disposition, reclassified: reclassified(baseStage, reviewStage, images) };
}

function executionLeg(key, reviewStage, candidateStage, reviewImages, candidateImages) {
  const leg = compareStage(key, reviewStage, candidateStage);
  return {
    ...leg,
    newWitnesses: withImages(leg.newWitnesses, candidateImages),
    unobservedWitnesses: withImages(leg.unobservedWitnesses, reviewImages),
  };
}

function attributeStage(key, baseStage, reviewStage, candidateStage, reviewImages, candidateImages) {
  const before = baseStage?.verdict ?? null;
  const reviewed = reviewStage?.verdict ?? null;
  const after = candidateStage?.verdict ?? null;
  const pending = Array.from(new Set([baseStage, reviewStage, candidateStage]
    .filter(stage => stage?.verdict === 'incomplete')
    .flatMap(stage => uncertainties(stage)))).sort();
  const execution = reviewStage && candidateStage
    ? executionLeg(key, reviewStage, candidateStage, reviewImages, candidateImages)
    : null;
  let attribution;
  if (before === null) {
    if (reviewed === after) {
      attribution = pending.length > 0 ? 'pending' : 'rules';
    } else {
      attribution = reviewed !== 'incomplete' && after !== 'incomplete' ? 'both' : 'pending';
    }
  } else if (after === null) {
    attribution = 'rules';
  } else {
    const knownRule = before !== 'incomplete' && reviewed !== 'incomplete';
    const knownExecution = reviewed !== 'incomplete' && after !== 'incomplete';
    const rerouted = execution !== null
      && (execution.newWitnesses.length > 0 || execution.unobservedWitnesses.length > 0);
    const ruleChanged = knownRule && before !== reviewed;
    const executionChanged = knownExecution && (reviewed !== after || rerouted);
    if (ruleChanged && executionChanged) {
      attribution = 'both';
    } else if (ruleChanged) {
      attribution = 'rules';
    } else if (executionChanged) {
      attribution = 'execution';
    } else {
      attribution = pending.length > 0 ? 'pending' : 'none';
    }
  }
  return {
    stage: key,
    before,
    reviewed,
    after,
    attribution,
    pending,
    rules: rulesLeg(baseStage, reviewStage, reviewImages),
    execution,
  };
}

function attributeChanges(before, after, review) {
  const left = before.report;
  const right = after.report;
  const middle = review.report;
  check(middle.review !== undefined, '复审报告缺少复审来源');
  check(middle.review.source === left.run && middle.review.sourceDigest === before.digest, '复审报告与基准演练不一致');
  check(middle.review.sourcePolicy.sha256 === left.policy.sha256, '复审基准规则与基准报告不一致');
  check(middle.capture.sha256 === left.capture.sha256, '复审采集与基准报告不一致');
  check(middle.policy.sha256 === right.policy.sha256, '复审规则与候选报告不一致');
  check(middle.capture.machine === right.capture.machine && middle.capture.clock === right.capture.clock, '报告运行环境不兼容');
  const baseStages = stageIndex(left);
  const reviewStages = stageIndex(middle);
  const candidateStages = stageIndex(right);
  check(
    reviewStages.size === candidateStages.size && Array.from(reviewStages.keys()).every(key => candidateStages.has(key)),
    '复审与候选覆盖范围不一致',
  );
  const keys = new Set([...baseStages.keys(), ...reviewStages.keys()]);
  const reviewImages = roleImages(middle);
  const candidateImages = roleImages(right);
  return {
    baseline: { run: left.run, digest: before.digest, policy: left.policy, images: left.images },
    candidate: { run: right.run, digest: after.digest, policy: right.policy, images: right.images },
    review: { run: middle.run, digest: review.digest },
    verdict: { before: left.verdict, reviewed: middle.verdict, after: right.verdict },
    outsidePolicyProbes: { reviewed: middle.outsidePolicyProbes, after: right.outsidePolicyProbes },
    stages: Array.from(keys).sort().map(key => attributeStage(
      key, baseStages.get(key), reviewStages.get(key), candidateStages.get(key), reviewImages, candidateImages,
    )),
  };
}

export function compareReports(before, after, review) {
  const left = before.report;
  const right = after.report;
  if (left.policy.sha256 !== right.policy.sha256) {
    check(review !== undefined, '报告使用了不同规则，无法直接比较');
    return attributeChanges(before, after, review);
  }
  check(review === undefined, '规则相同的报告无需复审对照');
  check(left.capture.machine === right.capture.machine && left.capture.clock === right.capture.clock, '报告运行环境不兼容');
  const first = stageIndex(left);
  const second = stageIndex(right);
  check(first.size === second.size && Array.from(first.keys()).every(key => second.has(key)), '报告覆盖范围不一致');
  return {
    policy: left.policy,
    baseline: { run: left.run, digest: before.digest },
    candidate: { run: right.run, digest: after.digest },
    stages: Array.from(first.keys()).sort().map(key => compareStage(key, first.get(key), second.get(key))),
  };
}
