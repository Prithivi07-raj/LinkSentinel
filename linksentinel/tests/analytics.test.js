/**
 * analytics.test.js - Unit and Regression Tests for Security Analytics Dashboard
 * for NOVA SPIRE — LinkSentinel
 */

import { computeSecurityAnalytics } from '../js/analytics.js';
import { analyzeLink, VERDICTS } from '../js/verdictEngine.js';
import { createScanReport } from '../js/scanReport.js';

export function runAnalyticsTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'Security Analytics Dashboard',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // 1. Empty History State
  try {
    const emptyStats = computeSecurityAnalytics([]);
    assert('Empty history yields 0 total scans', emptyStats.totalScans === 0);
    assert('Empty history yields 0 safe, review, suspicious, highRisk', 
      emptyStats.safeCount === 0 && 
      emptyStats.reviewCount === 0 && 
      emptyStats.suspiciousCount === 0 && 
      emptyStats.highRiskCount === 0
    );
    assert('Empty history yields 0 QR and URL counts', emptyStats.qrScanCount === 0 && emptyStats.urlScanCount === 0);
    assert('Empty history percentages are 0% without divide-by-zero errors', 
      emptyStats.percentages.safe === 0 && 
      emptyStats.percentages.suspicious === 0 &&
      emptyStats.percentages.qr === 0
    );
    assert('Empty history timeline is empty array', Array.isArray(emptyStats.recentTimeline) && emptyStats.recentTimeline.length === 0);
  } catch (err) {
    assert('Empty History State', false, { error: err.message });
  }

  // 2. Malformed / Non-Array Input Handling
  try {
    const nullStats = computeSecurityAnalytics(null);
    const undefinedStats = computeSecurityAnalytics(undefined);
    assert('Null input handled gracefully without throwing', nullStats.totalScans === 0);
    assert('Undefined input handled gracefully without throwing', undefinedStats.totalScans === 0);
  } catch (err) {
    assert('Malformed Input Handling', false, { error: err.message });
  }

  // 3. Mixed Multi-Scan Aggregation (Direct URL, QR Code, Plaintext QR)
  try {
    const history = [];

    // Scan 1: Clean HTTPS URL
    const a1 = analyzeLink('https://portal.campus.example/notice');
    a1.source = 'Direct Input';
    const rep1 = createScanReport(a1);
    history.push(rep1);

    // Scan 2: Suspicious Credential Trick URL (Score 75)
    const a2 = analyzeLink('https://paypal.com@evil.example/login');
    a2.source = 'Direct Input';
    const rep2 = createScanReport(a2);
    history.push(rep2);

    // Scan 3: Review Shortener URL (Score 35)
    const a3 = analyzeLink('https://bit.ly/security-notice');
    a3.source = 'Direct Input';
    const rep3 = createScanReport(a3);
    history.push(rep3);

    // Scan 4: Clean QR URL
    const a4 = analyzeLink('https://portal.campus.example/notice');
    a4.source = 'QR Code';
    const rep4 = createScanReport(a4);
    history.push(rep4);

    // Scan 5: Plaintext QR (Inert)
    const a5 = {
      input: 'LinkSentinel offline test: plain text only.',
      source: 'QR Code (Text)',
      verdict: VERDICTS.NO_RULES_TRIGGERED,
      summary: 'Inert plain text QR payload.',
      triggeredCount: 0,
      triggeredRules: [],
      timestamp: new Date().toISOString()
    };
    const rep5 = createScanReport(a5);
    history.push(rep5);

    const stats = computeSecurityAnalytics(history);

    assert('Total scans calculated accurately (5)', stats.totalScans === 5);
    assert('Safe results count accurate (3: 2 clean URLs + 1 inert text)', stats.safeCount === 3);
    assert('Review results count accurate (1)', stats.reviewCount === 1);
    assert('Suspicious results count accurate (1)', stats.suspiciousCount === 1);
    assert('High-risk count accurate (1: score >= 70)', stats.highRiskCount === 1);
    assert('QR scan count accurate (2: 1 QR URL + 1 QR Text)', stats.qrScanCount === 2);
    assert('URL scan count accurate (3 direct URLs)', stats.urlScanCount === 3);
  } catch (err) {
    assert('Mixed Multi-Scan Aggregation', false, { error: err.message });
  }

  // 4. Percentage Calculation Accuracy
  try {
    const history = [
      { verdict: VERDICTS.NO_RULES_TRIGGERED, source: 'Direct Input' },
      { verdict: VERDICTS.NO_RULES_TRIGGERED, source: 'Direct Input' },
      { verdict: VERDICTS.SUSPICIOUS, severityLevel: 'HIGH', calculatedScore: 75, source: 'Direct Input' },
      { verdict: VERDICTS.REVIEW, severityLevel: 'MEDIUM', calculatedScore: 35, source: 'QR Code', isQr: true }
    ];
    const stats = computeSecurityAnalytics(history);

    assert('Percentages sum to approximately 100%', stats.percentages.safe + stats.percentages.review + stats.percentages.suspicious === 100);
    assert('Safe percentage is 50%', stats.percentages.safe === 50);
    assert('Suspicious percentage is 25%', stats.percentages.suspicious === 25);
    assert('Review percentage is 25%', stats.percentages.review === 25);
    assert('QR scan ratio is 25%', stats.percentages.qr === 25);
    assert('URL scan ratio is 75%', stats.percentages.url === 75);
  } catch (err) {
    assert('Percentage Calculation Accuracy', false, { error: err.message });
  }

  // 5. Source Breakdown & Timeline Accuracy
  try {
    const history = [
      { id: 'URL-1', verdict: VERDICTS.SUSPICIOUS, calculatedScore: 80, source: 'Direct Input', timestamp: '2026-10-14T03:00:00Z' },
      { id: 'QR-2', verdict: VERDICTS.NO_RULES_TRIGGERED, calculatedScore: 0, source: 'QR Code', isQr: true, timestamp: '2026-10-14T03:05:00Z' },
      { id: 'QR-3', verdict: VERDICTS.NO_RULES_TRIGGERED, calculatedScore: 0, source: 'QR Code (Text)', isQr: true, timestamp: '2026-10-14T03:10:00Z' }
    ];
    const stats = computeSecurityAnalytics(history);

    assert('Source breakdown tracks directUrl (1)', stats.sourceBreakdown.directUrl === 1);
    assert('Source breakdown tracks qrUrl (1)', stats.sourceBreakdown.qrUrl === 1);
    assert('Source breakdown tracks qrText (1)', stats.sourceBreakdown.qrText === 1);
    assert('Recent timeline includes all 3 records', stats.recentTimeline.length === 3);
    assert('Timeline records preserve accurate scores', stats.recentTimeline[0].score === 80);
    assert('Timeline records preserve scan IDs', stats.recentTimeline[0].id === 'URL-1');
  } catch (err) {
    assert('Source Breakdown & Timeline Accuracy', false, { error: err.message });
  }

  return results;
}
