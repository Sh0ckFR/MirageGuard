import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { compileThreatFeed, isSafelisted } from '../scripts/build-threat-feed.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const safelist = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../feed/safelist.json'), 'utf8'),
);

test('anti-poisoning safelist blocks private, loopback, and public DNS IPs', () => {
  assert.equal(isSafelisted('8.8.8.8', safelist), true);
  assert.equal(isSafelisted('1.1.1.1', safelist), true);
  assert.equal(isSafelisted('10.24.0.5', safelist), true);
  assert.equal(isSafelisted('192.168.1.42', safelist), true);
  assert.equal(isSafelisted('127.0.0.1', safelist), true);
  assert.equal(isSafelisted('45.155.205.99', safelist), false);
});

test('collective threat feed enforces 21-day TTL, anti-Sybil source hashing, and Tier 1 vs Tier 2 consensus', () => {
  const now = Date.parse('2026-12-23T12:00:00Z');
  const dayMs = 24 * 60 * 60 * 1000;

  const reports = [
    // Safelisted poisoning attempt -> rejected
    {
      ip: '8.8.8.8',
      confidence: 100,
      reporterInstanceId: 'inst-a',
      reporterSourceHash: 'src-hash-1',
      observedAt: new Date(now - 1000).toISOString(),
    },
    // Expired 25 days ago (>21d TTL) -> expired
    {
      ip: '45.155.205.11',
      confidence: 95,
      reporterInstanceId: 'inst-a',
      reporterSourceHash: 'src-hash-1',
      observedAt: new Date(now - 25 * dayMs).toISOString(),
    },
    // Anti-Sybil test: 2 different instance IDs from the SAME /24 source hash -> must stay Tier 1!
    {
      ip: '45.155.205.22',
      confidence: 92,
      patterns: ['MACHINE_SPEED_ADAPTIVE_CHAIN'],
      reporterInstanceId: 'fake-inst-1',
      reporterSourceHash: 'same-attacker-subnet-hash',
      observedAt: new Date(now - 2 * dayMs).toISOString(),
    },
    {
      ip: '45.155.205.22',
      confidence: 94,
      patterns: ['MACHINE_SPEED_ADAPTIVE_CHAIN'],
      reporterInstanceId: 'fake-inst-2',
      reporterSourceHash: 'same-attacker-subnet-hash',
      observedAt: new Date(now - 1 * dayMs).toISOString(),
    },
    // Genuine multi-enterprise consensus: 2 distinct instances AND 2 distinct /24 sources -> Tier 2!
    {
      ip: '45.155.205.33',
      confidence: 92,
      patterns: ['SESSION_HONEYTOKEN_REUSED'],
      reporterInstanceId: 'enterprise-alpha',
      reporterSourceHash: 'subnet-hash-alpha',
      observedAt: new Date(now - 5 * dayMs).toISOString(),
    },
    {
      ip: '45.155.205.33',
      confidence: 96,
      patterns: ['CROSS_IP_HONEYTOKEN_PIVOT'],
      reporterInstanceId: 'enterprise-beta',
      reporterSourceHash: 'subnet-hash-beta',
      observedAt: new Date(now - 1 * dayMs).toISOString(),
    },
  ];

  const { feed, blocklistTxt, stats } = compileThreatFeed(reports, safelist, {
    nowMs: now,
    ttlDays: 21,
    tier2MinReporters: 2,
  });

  assert.equal(stats.rejectedSafelisted, 1);
  assert.equal(stats.rejectedExpired, 1);
  assert.equal(feed.tier1Count, 1);
  assert.equal(feed.tier2Count, 1);

  // Sybil spoof attempt stays Tier 1 and is excluded from blocklist.txt
  assert.equal(feed.entries['45.155.205.22'].tier, 1);
  assert.equal(feed.entries['45.155.205.22'].distinctSources, 1);
  assert.ok(!blocklistTxt.includes('45.155.205.22'));

  // Genuine cross-enterprise consensus reaches Tier 2
  assert.equal(feed.entries['45.155.205.33'].tier, 2);
  assert.equal(feed.entries['45.155.205.33'].distinctReporters, 2);
  assert.equal(feed.entries['45.155.205.33'].distinctSources, 2);
  assert.ok(blocklistTxt.includes('45.155.205.33'));
  assert.ok(!blocklistTxt.includes('8.8.8.8'));
});
