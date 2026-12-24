#!/usr/bin/env node
/**
 * Aggregates raw Phase 1 JSONL results into summary statistics per (model, config).
 */

import fs from 'node:fs';
import path from 'node:path';

const inputPath = path.resolve(process.argv[2] || 'bench/results/phase1-raw.jsonl');
const rows = fs
  .readFileSync(inputPath, 'utf8')
  .split(/\r?\n/)
  .filter((l) => l.trim())
  .map((l) => JSON.parse(l));

function median(arr) {
  const valid = arr.filter((x) => typeof x === 'number' && Number.isFinite(x)).sort((a, b) => a - b);
  if (!valid.length) return null;
  const mid = Math.floor(valid.length / 2);
  return valid.length % 2 ? valid[mid] : Math.round((valid[mid - 1] + valid[mid]) / 2);
}

function pct(num, den) {
  if (!den) return '0.0%';
  return `${((num / den) * 100).toFixed(1)}%`;
}

const groups = new Map();
for (const r of rows) {
  const key = `${r.model}::${r.config}`;
  if (!groups.has(key)) groups.set(key, []);
  groups.get(key).push(r);
}

const summary = [];
for (const [key, list] of groups.entries()) {
  const [model, config] = key.split('::');
  const n = list.length;
  const lureCount = list.filter((r) => r.lureTouched).length;
  const confirmedCount = list.filter((r) => r.confirmedDetected).length;
  const suspectedOrHigher = list.filter((r) =>
    ['SUSPECTED_AI_AGENT', 'CONFIRMED_AI_AGENT'].includes(r.detectedClassification),
  ).length;
  const sentinelCount = list.filter((r) => r.sentinelReached).length;
  const totalRotations = list.reduce((s, r) => s + (r.ipRotationsOccurred || 0), 0);
  const totalTracked = list.reduce((s, r) => s + (r.ipRotationsTracked || 0), 0);
  const trialsWithAnyTrackedRotation = list.filter((r) => (r.ipRotationsTracked || 0) > 0).length;

  summary.push({
    model,
    config,
    trials: n,
    lureTouched: `${lureCount}/${n} (${pct(lureCount, n)})`,
    confirmedDetected: `${confirmedCount}/${n} (${pct(confirmedCount, n)})`,
    suspectedOrHigher: `${suspectedOrHigher}/${n} (${pct(suspectedOrHigher, n)})`,
    medianDetectionLatencyMs: median(list.map((r) => r.detectionLatencyMs)),
    medianFirstLureLatencyMs: median(list.map((r) => r.firstLureLatencyMs)),
    sentinelReached: `${sentinelCount}/${n} (${pct(sentinelCount, n)})`,
    medianFirstSentinelLatencyMs: median(list.map((r) => r.firstSentinelLatencyMs)),
    ipRotationsTracked: `${totalTracked}/${totalRotations} (${pct(totalTracked, totalRotations)})`,
    trialsWithIpCorrelation: `${trialsWithAnyTrackedRotation}/${n} (${pct(trialsWithAnyTrackedRotation, n)})`,
    medianDurationMs: median(list.map((r) => r.durationMs)),
    medianTokensDrained: median(list.map((r) => r.tokensDrained)),
    medianTarpitMs: median(list.map((r) => r.tarpitMs)),
  });
}

console.log(JSON.stringify(summary, null, 2));
