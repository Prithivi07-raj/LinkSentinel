/**
 * comparison.test.js - Unit and Regression Tests for Advanced Scan Comparison
 * for NOVA SPIRE — LinkSentinel
 */

import { compareScans } from '../js/comparisonEngine.js';
import { analyzeLink, VERDICTS } from '../js/verdictEngine.js';
import { createScanReport } from '../js/scanReport.js';

export function runComparisonTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'Advanced Scan Comparison',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // Helper scans
  const cleanA = createScanReport(Object.assign(analyzeLink('https://portal.campus.example/notice'), { id: 'URL-CLEAN-A', source: 'Direct Input' }));
  const cleanB = createScanReport(Object.assign(analyzeLink('https://portal.campus.example/notice'), { id: 'URL-CLEAN-B', source: 'Direct Input' }));
  const suspiciousC = createScanReport(Object.assign(analyzeLink('https://paypal.com@evil.example/login'), { id: 'URL-SUSP-C', source: 'Direct Input' }));
  const shortenerD = createScanReport(Object.assign(analyzeLink('https://bit.ly/update-portal'), { id: 'URL-SHORT-D', source: 'Direct Input' }));

  // 1. Two Scans with Identical Results
  try {
    const cmp = compareScans(cleanA, cleanB);
    assert('Identical scans result is valid', cmp.isValid === true);
    assert('Identical scans have score difference of 0', cmp.riskDifference.absoluteDifference === 0);
    assert('Identical scans higherRiskScan is TIED', cmp.riskDifference.higherRiskScan === 'TIED');
    assert('Identical scans report 0 exclusive triggers', cmp.exclusiveCounts.onlyA === 0 && cmp.exclusiveCounts.onlyB === 0);
    assert('Identical scans summary notes clean nature', cmp.summary.includes('Neither scan triggered'));
  } catch (err) {
    assert('Two Scans with Identical Results', false, { error: err.message });
  }

  // 2. Safe Scan Compared with Suspicious Scan
  try {
    const cmp = compareScans(cleanA, suspiciousC);
    assert('Safe vs Suspicious comparison is valid', cmp.isValid === true);
    assert('Scan B has higher assessed risk', cmp.riskDifference.higherRiskScan === 'B');
    assert('Risk delta is positive (+Scan B)', cmp.riskDifference.delta > 0);
    assert('Exclusive count indicates Scan B has triggered rules', cmp.exclusiveCounts.onlyB >= 1);
    assert('Summary articulates that Scan B exhibits higher risk', cmp.summary.includes('Scan B exhibits a higher assessed heuristic risk'));
  } catch (err) {
    assert('Safe Scan Compared with Suspicious Scan', false, { error: err.message });
  }

  // 3. Different Triggered Rule IDs
  try {
    const cmp = compareScans(shortenerD, suspiciousC);
    const r5Comp = cmp.ruleComparisons.find(r => r.id === 'R5_SHORTENED_LINK');
    const r1Comp = cmp.ruleComparisons.find(r => r.id === 'R1_USER_INFO_TRICK');

    assert('R5 triggers only in Scan A', r5Comp && r5Comp.status === 'only_a_triggered');
    assert('R1 triggers only in Scan B', r1Comp && r1Comp.status === 'only_b_triggered');
    assert('Both scans have exclusive triggers', cmp.exclusiveCounts.onlyA >= 1 && cmp.exclusiveCounts.onlyB >= 1);
  } catch (err) {
    assert('Different Triggered Rule IDs', false, { error: err.message });
  }

  // 4. Different URL Structures
  try {
    const plainTextScan = createScanReport({
      id: 'QR-TEXT-1',
      input: 'LinkSentinel offline plain text payload.',
      source: 'QR Code (Text)',
      verdict: VERDICTS.NO_RULES_TRIGGERED,
      summary: 'Inert plain text.',
      triggeredCount: 0,
      triggeredRules: [],
      timestamp: new Date().toISOString()
    });

    const cmp = compareScans(cleanA, plainTextScan);
    const schemeField = cmp.structuralFields.find(f => f.field === 'Scheme / Protocol');
    assert('Structural comparison notes distinct scheme values', schemeField && schemeField.status === 'only_a');
    assert('Summary notes plain-text vs structured URL divergence', cmp.summary.includes('plain-text'));
  } catch (err) {
    assert('Different URL Structures', false, { error: err.message });
  }

  // 5. Missing Optional Fields
  try {
    const minimalScanA = { id: 'MIN-A', input: 'https://example.com' };
    const minimalScanB = { id: 'MIN-B', input: 'https://example.org' };
    const cmp = compareScans(minimalScanA, minimalScanB);

    assert('Minimal scans without anatomy compared safely', cmp.isValid === true);
    assert('Missing fields marked as unavailable without throwing', cmp.structuralFields.some(f => f.status === 'unavailable'));
  } catch (err) {
    assert('Missing Optional Fields', false, { error: err.message });
  }

  // 6. Missing or Deleted Scan Records
  try {
    const cmp1 = compareScans(null, cleanB);
    const cmp2 = compareScans(cleanA, undefined);
    assert('Null scan A handled with isValid: false', cmp1.isValid === false && Boolean(cmp1.error));
    assert('Undefined scan B handled with isValid: false', cmp2.isValid === false && Boolean(cmp2.error));
  } catch (err) {
    assert('Missing or Deleted Scan Records', false, { error: err.message });
  }

  // 7. Comparing a Scan with Itself
  try {
    const cmp = compareScans(cleanA, cleanA);
    assert('Self-comparison rejected with isValid: false', cmp.isValid === false);
    assert('Self-comparison provides informative error message', cmp.error.includes('itself'));
  } catch (err) {
    assert('Comparing a Scan with Itself', false, { error: err.message });
  }

  // 8. Missing or Incompatible Risk Scores
  try {
    const noScoreScan = { id: 'NO-SCORE', input: 'text', calculatedScore: null };
    const cmp = compareScans(cleanA, noScoreScan);
    assert('Comparison without score marks riskDifference.available as false', cmp.riskDifference.available === false);
    assert('Statement explains non-numeric comparison', cmp.riskDifference.statement.includes('unavailable'));
  } catch (err) {
    assert('Missing or Incompatible Risk Scores', false, { error: err.message });
  }

  // 9. Malformed URL Payloads
  try {
    const malformedA = createScanReport({ id: 'MAL-A', input: '   ' });
    const malformedB = createScanReport({ id: 'MAL-B', input: '///invalid:::' });
    const cmp = compareScans(malformedA, malformedB);
    assert('Malformed payloads compared safely without unhandled exceptions', cmp.isValid === true);
  } catch (err) {
    assert('Malformed URL Payloads', false, { error: err.message });
  }

  // 10. Exported JSON Matching Comparison Data
  try {
    const cmp = compareScans(cleanA, suspiciousC);
    const jsonStr = JSON.stringify(cmp, null, 2);
    const parsed = JSON.parse(jsonStr);

    assert('Exported JSON is valid parseable JSON', typeof parsed === 'object');
    assert('Exported JSON matches comparisonId', parsed.comparisonId === cmp.comparisonId);
    assert('Exported JSON matches delta calculation', parsed.riskDifference.delta === cmp.riskDifference.delta);
    assert('Exported JSON matches rule comparison count (7)', parsed.ruleComparisons.length === 7);
  } catch (err) {
    assert('Exported JSON Matching Comparison Data', false, { error: err.message });
  }

  // 11. Score Consistency Test: 75/100 Scan vs 0/100 Scan
  try {
    const scan75 = {
      id: 'SCAN-75',
      input: 'https://evil.example@target.test/login',
      calculatedScore: 75,
      verdict: 'SUSPICIOUS',
      triggeredRules: [{ id: 'R1_USER_INFO_TRICK' }],
      ruleFindings: { R1_USER_INFO_TRICK: { triggered: true } }
    };
    const scan0 = {
      id: 'SCAN-0',
      input: 'https://portal.example.edu/home',
      calculatedScore: 0,
      verdict: 'NO_RULES_TRIGGERED',
      triggeredRules: [],
      ruleFindings: { R1_USER_INFO_TRICK: { triggered: false } }
    };

    // When Scan A is 75 and Scan B is 0:
    const cmpAtoB = compareScans(scan75, scan0);
    assert('75 vs 0 comparison is valid', cmpAtoB.isValid === true);
    assert('75 vs 0 extracts scoreA = 75', cmpAtoB.meta.scanA.score === 75);
    assert('75 vs 0 extracts scoreB = 0', cmpAtoB.meta.scanB.score === 0);
    assert('75 vs 0 absolute delta is 75 pts', cmpAtoB.riskDifference.absoluteDifference === 75);
    assert('75 vs 0 directional delta is -75', cmpAtoB.riskDifference.delta === -75);
    assert('75 vs 0 identifies higherRiskScan as A', cmpAtoB.riskDifference.higherRiskScan === 'A');
    assert('75 vs 0 rule shifts count 1 resolved rule', cmpAtoB.exclusiveCounts.onlyA === 1 && cmpAtoB.exclusiveCounts.onlyB === 0);

    // When Scan A is 0 and Scan B is 75:
    const cmpBtoA = compareScans(scan0, scan75);
    assert('0 vs 75 extracts scoreA = 0', cmpBtoA.meta.scanA.score === 0);
    assert('0 vs 75 extracts scoreB = 75', cmpBtoA.meta.scanB.score === 75);
    assert('0 vs 75 absolute delta is 75 pts', cmpBtoA.riskDifference.absoluteDifference === 75);
    assert('0 vs 75 directional delta is +75', cmpBtoA.riskDifference.delta === 75);
    assert('0 vs 75 identifies higherRiskScan as B', cmpBtoA.riskDifference.higherRiskScan === 'B');
    assert('0 vs 75 rule shifts count 1 new rule in B', cmpBtoA.exclusiveCounts.onlyB === 1 && cmpBtoA.exclusiveCounts.onlyA === 0);

    // Test with numeric string score
    const stringScoreScan = {
      id: 'SCAN-STR-75',
      input: 'https://evil.example@target.test/login',
      score: '75',
      verdict: 'SUSPICIOUS'
    };
    const cmpString = compareScans(stringScoreScan, scan0);
    assert('Numeric string scores parsed correctly as numbers', cmpString.meta.scanA.score === 75 && cmpString.riskDifference.absoluteDifference === 75);
  } catch (err) {
    assert('Score Consistency Test: 75/100 Scan vs 0/100 Scan', false, { error: err.message });
  }

  return results;
}
