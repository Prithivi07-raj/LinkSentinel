/**
 * verdictEngine.js - Deterministic verdict aggregation for NOVA SPIRE — LinkSentinel
 * 
 * Aggregation logic:
 * - Any finding with severity 'SUSPICIOUS' => Overall verdict: SUSPICIOUS
 * - Otherwise, any finding with severity 'REVIEW' => Overall verdict: REVIEW
 * - Otherwise => Overall verdict: NO RULE TRIGGERED
 * 
 * Returns every triggered rule and explains findings in full detail.
 */

import { parseUrl } from './urlParser.js';
import { evaluateAllRules } from './ruleEngine.js';
import { threatDb, MATCH_TYPES } from './threatDatabase.js';

export const VERDICTS = {
  SUSPICIOUS: 'SUSPICIOUS',
  REVIEW: 'REVIEW',
  NO_RULES_TRIGGERED: 'NO RULE TRIGGERED'
};

/**
 * Aggregates evaluated rules into a deterministic final verdict.
 * Confirmed local threat-intelligence database matches strictly override low heuristic scores.
 * @param {string|Object} input - Raw URL string or pre-parsed URL object
 * @param {Object} [options] - Optional configurations
 * @returns {Object} Comprehensive analysis and verdict report
 */
export function analyzeLink(input, options = {}) {
  const parsed = typeof input === 'string' ? parseUrl(input) : input;
  const rawInput = parsed?.originalInput || (typeof input === 'string' ? input : '');
  const allRules = evaluateAllRules(parsed);

  const triggeredRules = allRules.filter(rule => rule.triggered);
  const suspiciousRules = triggeredRules.filter(rule => rule.severity === 'SUSPICIOUS');
  const reviewRules = triggeredRules.filter(rule => rule.severity === 'REVIEW');

  let verdict = VERDICTS.NO_RULES_TRIGGERED;
  let summary = 'No known risk indicators were triggered. Link uses standard secure conventions.';

  // 1. Calculate base heuristic verdict
  if (suspiciousRules.length > 0) {
    verdict = VERDICTS.SUSPICIOUS;
    summary = `Flagged as SUSPICIOUS due to ${suspiciousRules.length} high-severity risk indicator(s): ${suspiciousRules.map(r => r.name).join(', ')}. Exercise extreme caution and do not enter credentials.`;
  } else if (reviewRules.length > 0) {
    verdict = VERDICTS.REVIEW;
    summary = `Flagged for REVIEW due to ${reviewRules.length} cautionary indicator(s): ${reviewRules.map(r => r.name).join(', ')}. Manual verification is recommended before interacting.`;
  }

  // 2. Query Local Threat Intelligence Database (zero network, strictly local)
  let threatMatch = null;
  if (parsed && parsed.isValid) {
    const lookupUrl = parsed.normalizedUrl || rawInput;
    threatMatch = threatDb.lookup(lookupUrl);
  }

  // 3. Evaluate Redirect Analysis Result (if supplied or options provided)
  let redirectResult = options.redirectResult || null;

  // 4. Determine Final Verdict with Priority Ordering:
  // Priority A: Confirmed threat match on direct target URL
  // Priority B: Confirmed threat match found on redirect chain hop
  // Priority C: Suspicious redirect chain indicators (e.g. IP literal hop, loop, @-trick)
  // Priority D: Heuristic findings with SUSPICIOUS severity
  // Priority E: Multi-redirect threshold exceeded (>= 3 hops) -> REVIEW
  // Priority F: Heuristic findings with REVIEW severity
  // Priority G: Redirect inspection incomplete (blocked, timeout) -> Flag in summary/status
  // Priority H: Stale dataset warning (when otherwise no rules triggered)
  // Priority I: Clean / No Rules Triggered

  let threatOverrideApplied = false;
  let finalReason = summary;

  if (threatMatch && threatMatch.matched) {
    const rec = threatMatch.record;
    threatOverrideApplied = true;
    verdict = VERDICTS.SUSPICIOUS;
    const scopeLabel = threatMatch.matchScope === 'HOST_DOMAIN' ? 'Host/Domain Scope' : 'Exact URL';
    const sourceLabel = threatMatch.records && threatMatch.records.length > 1
      ? threatMatch.records.map(r => r.source).join(' & ')
      : rec.source;
    finalReason = `CRITICAL THREAT: Flagged by Local Threat Database [${sourceLabel}] as confirmed ${rec.category.toUpperCase()} (${scopeLabel}). Target: "${rec.targetBrand || rec.indicator}". Threat intelligence match takes strict priority over heuristic evaluation.`;
    summary = finalReason;
  } else if (redirectResult && redirectResult.threatMatch && redirectResult.threatMatch.matched) {
    threatOverrideApplied = true;
    verdict = VERDICTS.SUSPICIOUS;
    const hopRec = redirectResult.threatMatch.record;
    finalReason = `CRITICAL THREAT IN REDIRECT CHAIN: Hop #${redirectResult.threatMatchingHop} matches ${hopRec.source} as confirmed ${hopRec.category.toUpperCase()} targeting "${hopRec.targetBrand || hopRec.indicator}". Direct target redirects to confirmed malicious infrastructure.`;
    summary = finalReason;
  } else if (redirectResult && redirectResult.verdict === 'SUSPICIOUS_REDIRECT_CHAIN') {
    verdict = VERDICTS.SUSPICIOUS;
    finalReason = `SUSPICIOUS REDIRECT CHAIN: ${redirectResult.reason}`;
    summary = finalReason;
  } else if (suspiciousRules.length > 0) {
    verdict = VERDICTS.SUSPICIOUS;
    finalReason = summary;
  } else if (redirectResult && redirectResult.verdict === 'MULTI_REDIRECT_REVIEW') {
    verdict = VERDICTS.REVIEW;
    finalReason = `MULTI-REDIRECT REVIEW: ${redirectResult.reason}`;
    summary = finalReason;
  } else if (reviewRules.length > 0) {
    verdict = VERDICTS.REVIEW;
    finalReason = summary;
  } else if (redirectResult && redirectResult.verdict === 'REDIRECT_INSPECTION_INCOMPLETE') {
    verdict = VERDICTS.REVIEW;
    finalReason = `INCOMPLETE REDIRECT INSPECTION: ${redirectResult.reason}. Safe classification denied.`;
    summary = finalReason;
  } else if (threatMatch && threatMatch.matchType === 'CHECK_INCOMPLETE_STALE') {
    finalReason = `THREAT CHECK INCOMPLETE: Local threat intelligence cache is stale (>30 days). No heuristic rules triggered, but dataset requires refresh.`;
    summary = finalReason;
  }

  // Calculate clean, independent heuristic score (0-100) based strictly on heuristic rule findings
  let heuristicScore = 0;
  if (suspiciousRules.length > 0) {
    heuristicScore = Math.min(100, 60 + (triggeredRules.length * 15));
  } else if (reviewRules.length > 0) {
    heuristicScore = Math.min(59, 20 + (triggeredRules.length * 15));
  } else {
    heuristicScore = 0;
  }

  return {
    input: rawInput,
    parsed,
    verdict,
    summary,
    finalReason,
    heuristicScore,
    threatMatch: threatMatch?.matched ? threatMatch : (threatMatch || null),
    threatOverrideApplied,
    redirectResult,
    triggeredCount: triggeredRules.length,
    triggeredRules,
    suspiciousRules,
    reviewRules,
    allRules,
    timestamp: new Date().toISOString()
  };
}
