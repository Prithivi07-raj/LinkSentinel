/**
 * intelligence.test.js - Unit and Regression Tests for Offline Threat Intelligence Insights
 * for NOVA SPIRE — LinkSentinel
 */

import { generateOfflineThreatIntelligence, INDICATOR_CATEGORIES } from '../js/intelligenceEngine.js';
import { analyzeLink, VERDICTS } from '../js/verdictEngine.js';
import { createScanReport } from '../js/scanReport.js';

export function runIntelligenceTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'Offline Threat Intelligence',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // 1. Empty Scan History
  try {
    const intel = generateOfflineThreatIntelligence([]);
    assert('Empty scan history has sample size 0', intel.sampleSize === 0);
    assert('Empty scan history has 0 scansWithFindings', intel.scansWithFindings === 0);
    assert('Empty scan history has 0 insights', intel.insights.length === 0);
    assert('Empty scan history displays clear pattern summary', intel.patternSummary.includes('No scan history recorded'));
    assert('Empty scan history rule frequencies initialized to 0', intel.ruleFrequencies.every(r => r.count === 0));
  } catch (err) {
    assert('Empty Scan History', false, { error: err.message });
  }

  // 2. One Stored Scan
  try {
    const singleScan = createScanReport(Object.assign(analyzeLink('https://paypal.com@evil.example/login'), { id: 'SCAN-SINGLE', source: 'Direct Input' }));
    const intel = generateOfflineThreatIntelligence([singleScan]);

    assert('Single scan yields sample size 1', intel.sampleSize === 1);
    assert('Scans with findings equals 1', intel.scansWithFindings === 1);
    assert('R1_USER_INFO_TRICK count is 1', intel.ruleFrequencies.find(r => r.id === 'R1_USER_INFO_TRICK').count === 1);
    assert('Generates insight for R1', intel.insights.some(i => i.ruleId === 'R1_USER_INFO_TRICK'));
  } catch (err) {
    assert('One Stored Scan', false, { error: err.message });
  }

  // 3. Multiple Scans with Repeated Rule IDs
  try {
    const s1 = createScanReport(Object.assign(analyzeLink('https://paypal.com@evil.example/login'), { id: 'S1', source: 'Direct Input' }));
    const s2 = createScanReport(Object.assign(analyzeLink('https://campus.example@evil-spoof.example/test'), { id: 'S2', source: 'Direct Input' }));
    const s3 = createScanReport(Object.assign(analyzeLink('https://portal.campus.example/notice'), { id: 'S3', source: 'Direct Input' }));

    const intel = generateOfflineThreatIntelligence([s1, s2, s3]);
    const r1Stat = intel.ruleFrequencies.find(r => r.id === 'R1_USER_INFO_TRICK');

    assert('R1 counted across both occurrences (count 2)', r1Stat && r1Stat.count === 2);
    assert('Total unique scans evaluated is 3', intel.sampleSize === 3);
    assert('Scans with findings is 2', intel.scansWithFindings === 2);
    assert('Clean scans count is 1', intel.cleanScans === 1);
  } catch (err) {
    assert('Multiple Scans with Repeated Rule IDs', false, { error: err.message });
  }

  // 4. Duplicate Scan Records (Avoid Double Counting)
  try {
    const s1 = createScanReport(Object.assign(analyzeLink('https://paypal.com@evil.example/login'), { id: 'S-DUP', source: 'Direct Input' }));
    // Same scan object submitted twice
    const intel = generateOfflineThreatIntelligence([s1, s1]);

    assert('Duplicate scan records deduped to 1 unique scan', intel.sampleSize === 1);
    assert('R1 frequency is 1 (not double counted to 2)', intel.ruleFrequencies.find(r => r.id === 'R1_USER_INFO_TRICK').count === 1);
  } catch (err) {
    assert('Duplicate Scan Records', false, { error: err.message });
  }

  // 5. Multiple Rules Triggered in One Scan
  try {
    // Insecure HTTP + IP Address + Login Path: triggers R3 and R7
    const comboScan = createScanReport(Object.assign(analyzeLink('http://192.0.2.1/login'), { id: 'COMBO-1', source: 'Direct Input' }));
    const intel = generateOfflineThreatIntelligence([comboScan]);

    const r3 = intel.ruleFrequencies.find(r => r.id === 'R3_IP_WITH_LOGIN');
    const r7 = intel.ruleFrequencies.find(r => r.id === 'R7_HTTP_LOGIN');

    assert('R3 triggered and counted', r3 && r3.count === 1);
    assert('R7 triggered and counted', r7 && r7.count === 1);
    assert('Scans with findings is 1 (not counted twice)', intel.scansWithFindings === 1);
    assert('Active rules count is at least 2', intel.activeRules.length >= 2);
  } catch (err) {
    assert('Multiple Rules Triggered in One Scan', false, { error: err.message });
  }

  // 6. Missing Rule Evidence Handled Safely
  try {
    const syntheticScan = {
      id: 'SYNTH-1',
      source: 'Direct Input',
      verdict: VERDICTS.SUSPICIOUS,
      triggeredRules: [{ id: 'R1_USER_INFO_TRICK', name: 'Trick', evidence: null }]
    };
    const intel = generateOfflineThreatIntelligence([syntheticScan]);

    assert('Null rule evidence handled gracefully', intel.sampleSize === 1);
    assert('R1 frequency recorded safely', intel.ruleFrequencies.find(r => r.id === 'R1_USER_INFO_TRICK').count === 1);
  } catch (err) {
    assert('Missing Rule Evidence', false, { error: err.message });
  }

  // 7. Correct Affected-Scan Counts & Percentages
  try {
    const s1 = createScanReport(Object.assign(analyzeLink('https://bit.ly/token1'), { id: 'SHORT-1' }));
    const s2 = createScanReport(Object.assign(analyzeLink('https://tinyurl.com/token2'), { id: 'SHORT-2' }));
    const s3 = createScanReport(Object.assign(analyzeLink('https://portal.example/clean'), { id: 'CLEAN-3' }));
    const s4 = createScanReport(Object.assign(analyzeLink('https://docs.example/clean'), { id: 'CLEAN-4' }));

    const intel = generateOfflineThreatIntelligence([s1, s2, s3, s4]);
    const r5Insight = intel.insights.find(i => i.ruleId === 'R5_SHORTENED_LINK');

    assert('R5 affectedCount is 2', r5Insight && r5Insight.affectedCount === 2);
    assert('R5 affectedPercentage is 50% (2 of 4)', r5Insight && r5Insight.affectedPercentage === 50);
  } catch (err) {
    assert('Correct Affected-Scan Counts', false, { error: err.message });
  }

  // 8. Correct Sample-Size Calculations
  try {
    const records = [
      { id: 'REC-1', input: 'a' },
      { id: 'REC-2', input: 'b' },
      { id: 'REC-3', input: 'c' },
      { id: 'REC-4', input: 'd' }
    ];
    const intel = generateOfflineThreatIntelligence(records);

    assert('Sample size matches distinct record count (4)', intel.sampleSize === 4);
    assert('Total scans matches length (4)', intel.totalScans === 4);
  } catch (err) {
    assert('Correct Sample-Size Calculations', false, { error: err.message });
  }

  // 9. Correct Supporting Report References
  try {
    const targetScan = createScanReport(Object.assign(analyzeLink('https://paypal.com@evil.example/login'), { id: 'REPORT-TARGET-99' }));
    const intel = generateOfflineThreatIntelligence([targetScan]);
    const r1Insight = intel.insights.find(i => i.ruleId === 'R1_USER_INFO_TRICK');

    assert('Insight includes exact supporting scan ID', r1Insight && r1Insight.supportingScanIds.includes('REPORT-TARGET-99'));
  } catch (err) {
    assert('Correct Supporting Report References', false, { error: err.message });
  }

  // 10. No External Network Access Required (Invariance Check)
  try {
    const intel = generateOfflineThreatIntelligence([]);
    assert('Offline disclaimer explicitly present', Boolean(intel.disclaimer && intel.disclaimer.includes('local in-memory session')));
  } catch (err) {
    assert('No External Network Access Required', false, { error: err.message });
  }

  return results;
}
