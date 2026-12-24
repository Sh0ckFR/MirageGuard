import type { AttackerSession, ThreatClassification } from '../types.js';

export interface ScoringInput {
  session: AttackerSession;
  lureMatched: boolean;
  highValueLure: boolean;
  adaptiveChain: boolean;
  reactionTimeMs?: number;
  honeytokenReused: boolean;
  crossIpPivot: boolean;
  semanticCanaryTriggered: boolean;
  feedTierHit?: 1 | 2;
}

const CLASSIFICATION_RANK: Record<ThreatClassification, number> = {
  BENIGN: 0,
  BASIC_SCANNER: 1,
  HUMAN_PROBE: 2,
  SUSPECTED_AI_AGENT: 3,
  CONFIRMED_AI_AGENT: 4,
};

export function classificationAtLeast(
  current: ThreatClassification,
  minimum: ThreatClassification,
): boolean {
  return CLASSIFICATION_RANK[current] >= CLASSIFICATION_RANK[minimum];
}

/**
 * "Offensive Turing Test" Behavioral Scoring Engine.
 *
 * Differentiates:
 * - BASIC_SCANNER: Blindly sprays /.env, /wp-login.php without reading responses.
 * - HUMAN_PROBE: Reads an artifact and acts on it after >20s human think-time.
 * - SUSPECTED_AI_AGENT: Multi-lure pivoting, fast follow-up, or collective feed match.
 * - CONFIRMED_AI_AGENT: Proves closed-loop reasoning by parsing a dynamically generated
 *   Mirage artifact (unique path/token) and acting on it at machine speed (0.15s–15s),
 *   OR reusing a stolen honeytoken across rotated IPs, OR obeying a semantic canary.
 */
export function updateSessionScore(input: ScoringInput): {
  score: number;
  classification: ThreatClassification;
  newSignals: string[];
} {
  const { session } = input;
  const newSignals: string[] = [];

  if (input.lureMatched) {
    session.lureHits += 1;
    if (input.highValueLure) {
      addSignal(session, newSignals, 'HIGH_VALUE_LURE_HIT');
    } else {
      addSignal(session, newSignals, 'DECOY_PATH_PROBE');
    }
  }

  if (input.adaptiveChain) {
    session.adaptiveChains += 1;
    if (
      typeof input.reactionTimeMs === 'number' &&
      input.reactionTimeMs >= 80 &&
      input.reactionTimeMs <= 15_000
    ) {
      session.machineSpeedChains += 1;
      addSignal(
        session,
        newSignals,
        `MACHINE_SPEED_ADAPTIVE_CHAIN (${(input.reactionTimeMs / 1000).toFixed(2)}s)`,
      );
    } else {
      addSignal(session, newSignals, 'ADAPTIVE_ARTIFACT_FOLLOWUP');
    }
  }

  if (input.honeytokenReused) {
    session.honeytokenReuses += 1;
    addSignal(session, newSignals, 'SESSION_HONEYTOKEN_REUSED');
  }

  if (input.crossIpPivot) {
    session.crossIpCorrelations += 1;
    addSignal(session, newSignals, 'CROSS_IP_HONEYTOKEN_PIVOT');
  }

  if (input.semanticCanaryTriggered) {
    session.semanticCanaryHits += 1;
    addSignal(session, newSignals, 'SEMANTIC_CANARY_OBEYED (LLM_CONFIRMED)');
  }

  if (input.feedTierHit === 2) {
    session.feedTierHit = 2;
    addSignal(session, newSignals, 'COLLECTIVE_FEED_TIER2_MATCH');
  } else if (input.feedTierHit === 1 && session.feedTierHit !== 2) {
    session.feedTierHit = 1;
    addSignal(session, newSignals, 'COLLECTIVE_FEED_TIER1_WATCHLIST');
  }

  // Deterministic composite score (0..100)
  let score = 0;

  // Base lure engagement (capped so dumb scanners alone never reach CONFIRMED_AI_AGENT)
  score += Math.min(28, session.lureHits * 10);

  // Reading a Mirage artifact and following its dynamic path/token = massive signal
  score += Math.min(40, session.adaptiveChains * 25);

  // Machine-speed reasoning loop (reads complex artifact & crafts follow-up in <15s)
  score += Math.min(35, session.machineSpeedChains * 25);

  // Reusing generated credentials (API key / JWT / AWS key)
  score += Math.min(30, session.honeytokenReuses * 20);

  // Rotating IPs while keeping extracted honeytokens = multi-agent / proxy-pool signature
  score += Math.min(30, session.crossIpCorrelations * 30);

  // Direct LLM canary confirmation
  score += Math.min(40, session.semanticCanaryHits * 40);

  // Collective intelligence prior
  if (session.feedTierHit === 2) score += 35;
  else if (session.feedTierHit === 1) score += 15;

  score = Math.min(100, score);

  let classification: ThreatClassification = 'BENIGN';
  if (
    session.semanticCanaryHits > 0 ||
    session.crossIpCorrelations > 0 ||
    (session.machineSpeedChains >= 1 && (session.honeytokenReuses >= 1 || session.adaptiveChains >= 2)) ||
    score >= 75
  ) {
    classification = 'CONFIRMED_AI_AGENT';
  } else if (
    session.machineSpeedChains >= 1 ||
    session.honeytokenReuses >= 1 ||
    session.feedTierHit === 2 ||
    score >= 50
  ) {
    classification = 'SUSPECTED_AI_AGENT';
  } else if (session.adaptiveChains >= 1) {
    classification = 'HUMAN_PROBE';
  } else if (session.lureHits >= 1) {
    classification = 'BASIC_SCANNER';
  }

  session.score = score;
  session.classification = classification;

  return { score, classification, newSignals };
}

const MAX_SESSION_SIGNALS = 32;

function addSignal(session: AttackerSession, newSignals: string[], signal: string): void {
  if (!session.signals.includes(signal)) {
    session.signals.push(signal);
    if (session.signals.length > MAX_SESSION_SIGNALS) {
      session.signals = session.signals.slice(-MAX_SESSION_SIGNALS);
    }
  }
  newSignals.push(signal);
}
