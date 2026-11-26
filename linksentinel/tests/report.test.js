/**
 * report.test.js - Unit tests for Scan Report Generation, JSON & PDF Export, and Sanitization
 * for NOVA SPIRE — LinkSentinel
 */

import { createScanReport, escapeHtml, generateOfflinePdfBuffer } from '../js/scanReport.js';
import { analyzeLink, VERDICTS } from '../js/verdictEngine.js';

export function runReportTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'Scan Report & Exporters',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // 1. Normal Benign URL Report
  try {
    const rawAnalysis = analyzeLink('https://portal.campus.example/notice');
    rawAnalysis.source = 'Direct Input';
    const report = createScanReport(rawAnalysis);

    assert('Benign URL report has valid ID', report.id && report.id.startsWith('URL-'));
    assert('Benign URL report verdict match', report.verdict === VERDICTS.NO_RULES_TRIGGERED);
    assert('Benign URL report severity is LOW', report.severityLevel === 'LOW');
    assert('Benign URL report calculated score is 0', report.calculatedScore === 0);
    assert('Benign URL anatomy is available and parsed', report.anatomy.available === true && report.anatomy.hostname === 'portal.campus.example');
    assert('Benign URL rule findings list all 7 rules', report.allRules.length === 7);
  } catch (err) {
    assert('Normal Benign URL Report', false, { error: err.message });
  }

  // 2. Suspicious URL Report
  try {
    const rawAnalysis = analyzeLink('https://paypal.com@evil.example/login');
    rawAnalysis.source = 'Direct Input';
    const report = createScanReport(rawAnalysis);

    assert('Suspicious report has HIGH severity', report.severityLevel === 'HIGH');
    assert('Suspicious report has elevated risk score (>60)', report.calculatedScore >= 60);
    assert('Suspicious report flags user-info', report.anatomy.hasUserInfo === true);
    assert('Suspicious report contains R1 trigger', report.triggeredRules.some(r => r.id === 'R1_USER_INFO_TRICK'));
  } catch (err) {
    assert('Suspicious URL Report', false, { error: err.message });
  }

  // 3. QR URL Scan Report
  try {
    const rawAnalysis = analyzeLink('https://portal.campus.example/notice');
    rawAnalysis.source = 'QR Code';
    const report = createScanReport(rawAnalysis);

    assert('QR URL report marked isQr: true', report.isQr === true);
    assert('QR URL report source preserved', report.source === 'QR Code');
    assert('QR URL report has decodedPayload', report.decodedPayload === 'https://portal.campus.example/notice');
  } catch (err) {
    assert('QR URL Scan Report', false, { error: err.message });
  }

  // 4. Plain-text QR Report
  try {
    const textEntry = {
      input: 'LinkSentinel offline test: plain text only.',
      source: 'QR Code (Text)',
      verdict: VERDICTS.NO_RULES_TRIGGERED,
      summary: 'Inert plain text QR payload.',
      triggeredCount: 0,
      triggeredRules: [],
      timestamp: new Date().toISOString()
    };
    const report = createScanReport(textEntry);

    assert('Plain-text report classified properly', report.payloadClassification === 'Plain Informational Text');
    assert('Plain-text report anatomy unavailable', report.anatomy === null);
    assert('Plain-text report does not flag rules', report.triggeredCount === 0);
  } catch (err) {
    assert('Plain-text QR Report', false, { error: err.message });
  }

  // 5. Missing fields and malformed input handling
  try {
    const malformed = createScanReport({});
    assert('Malformed empty scan generates safe report ID', Boolean(malformed.id));
    assert('Malformed empty scan has fallback summary', Boolean(malformed.summary));
    assert('Malformed empty scan handles anatomy safely', malformed.anatomy === null);
  } catch (err) {
    assert('Missing fields handling', false, { error: err.message });
  }

  // 6. HTML Injection Sanitization
  try {
    const xss = '<script>alert("xss")</script>&"\'';
    const escaped = escapeHtml(xss);
    assert('HTML injection characters escaped safely', !escaped.includes('<') && !escaped.includes('>') && escaped.includes('&lt;script&gt;'));
  } catch (err) {
    assert('HTML Injection Sanitization', false, { error: err.message });
  }

  // 7. Offline PDF Buffer Generation
  try {
    const rawAnalysis = analyzeLink('https://portal.campus.example/notice');
    const report = createScanReport(rawAnalysis);
    const pdfBytes = generateOfflinePdfBuffer(report);

    assert('Offline PDF buffer is Uint8Array', pdfBytes instanceof Uint8Array);
    assert('Offline PDF buffer has standard header', new TextDecoder().decode(pdfBytes.subarray(0, 8)).startsWith('%PDF-1.4'));
    assert('Offline PDF buffer has non-trivial size (>500 bytes)', pdfBytes.length > 500);
  } catch (err) {
    assert('Offline PDF Buffer Generation', false, { error: err.message });
  }

  // 8. Zero Network and Navigation Invariance
  try {
    const rawAnalysis = analyzeLink('https://evil.example/malware');
    const report = createScanReport(rawAnalysis);
    assert('Report explicitly states zero network verification', report.networkStatus.includes('ZERO_NETWORK_AIRGAP_VERIFIED'));
  } catch (err) {
    assert('Zero Network and Navigation Invariance', false, { error: err.message });
  }

  // 9. Structured JSON Export Validity & Completeness (Benign URL)
  try {
    const rawAnalysis = analyzeLink('https://portal.campus.example/notice');
    rawAnalysis.source = 'Direct Input';
    const report = createScanReport(rawAnalysis);
    const jsonStr = JSON.stringify(report, null, 2);
    const parsedJson = JSON.parse(jsonStr);

    assert('JSON export string is valid parseable JSON', typeof parsedJson === 'object' && parsedJson !== null);
    assert('JSON export has required root metadata fields', Boolean(parsedJson.id && parsedJson.timestamp && parsedJson.source && parsedJson.verdict));
    assert('JSON export has severity, score, summary, and limitations', Boolean(parsedJson.severityLevel && parsedJson.summary && parsedJson.limitations));
    assert('JSON export contains valid anatomy for benign URL', parsedJson.anatomy !== null && parsedJson.anatomy.hostname === 'portal.campus.example');
    assert('JSON export does not invent triggered rules for benign URL', parsedJson.triggeredCount === 0 && Array.isArray(parsedJson.triggeredRules) && parsedJson.triggeredRules.length === 0);
  } catch (err) {
    assert('Structured JSON Export Validity (Benign URL)', false, { error: err.message });
  }

  // 10. Structured JSON Export Validity & Evidence (Suspicious URL)
  try {
    const rawAnalysis = analyzeLink('https://paypal.com@evil.example/login');
    rawAnalysis.source = 'Direct Input';
    const report = createScanReport(rawAnalysis);
    const jsonStr = JSON.stringify(report, null, 2);
    const parsedJson = JSON.parse(jsonStr);

    assert('Suspicious JSON report has HIGH severity', parsedJson.severityLevel === 'HIGH');
    assert('Suspicious JSON report has risk score >= 60', parsedJson.calculatedScore >= 60);
    assert('Suspicious JSON report contains triggered rules array', Array.isArray(parsedJson.triggeredRules) && parsedJson.triggeredRules.length > 0);
    const r1 = parsedJson.triggeredRules.find(r => r.id === 'R1_USER_INFO_TRICK');
    assert('Suspicious JSON report preserves exact rule evidence object', Boolean(r1 && r1.evidence && r1.evidence.userInfo === 'paypal.com' && r1.evidence.actualDestination === 'evil.example'));
    assert('Suspicious JSON report preserves full explanation text', Boolean(r1 && r1.explanation));
  } catch (err) {
    assert('Structured JSON Export Validity (Suspicious URL)', false, { error: err.message });
  }

  // 11. Structured JSON Export (Benign QR URL)
  try {
    const rawAnalysis = analyzeLink('https://portal.campus.example/notice');
    rawAnalysis.source = 'QR Code';
    const report = createScanReport(rawAnalysis);
    const parsedJson = JSON.parse(JSON.stringify(report));

    assert('QR URL JSON report sets isQr true', parsedJson.isQr === true);
    assert('QR URL JSON report preserves decodedPayload', parsedJson.decodedPayload === 'https://portal.campus.example/notice');
    assert('QR URL JSON report preserves scan source', parsedJson.source === 'QR Code');
    assert('QR URL JSON report includes anatomy', parsedJson.anatomy !== null && parsedJson.anatomy.available === true);
  } catch (err) {
    assert('Structured JSON Export (Benign QR URL)', false, { error: err.message });
  }

  // 12. Structured JSON Export (Plain-Text QR Payload)
  try {
    const textEntry = {
      input: 'LinkSentinel offline test: plain text only.',
      source: 'QR Code (Text)',
      verdict: VERDICTS.NO_RULES_TRIGGERED,
      summary: 'Inert plain text QR payload.',
      triggeredCount: 0,
      triggeredRules: [],
      timestamp: new Date().toISOString()
    };
    const report = createScanReport(textEntry);
    const parsedJson = JSON.parse(JSON.stringify(report));

    assert('Plain-text QR JSON report sets anatomy to null (no fake anatomy)', parsedJson.anatomy === null);
    assert('Plain-text QR JSON report has decodedPayload', parsedJson.decodedPayload === 'LinkSentinel offline test: plain text only.');
    assert('Plain-text QR JSON report has plain text classification', parsedJson.payloadClassification === 'Plain Informational Text');
    assert('Plain-text QR JSON report triggeredRules is empty array', Array.isArray(parsedJson.triggeredRules) && parsedJson.triggeredRules.length === 0);
  } catch (err) {
    assert('Structured JSON Export (Plain-Text QR)', false, { error: err.message });
  }

  // 13. Consistency Across Scanning, History, PDF, and JSON
  try {
    // Simulate multiple scans in history
    const history = [];
    
    // Scan 1: Suspicious URL
    const a1 = analyzeLink('https://paypal.com@evil.example/login');
    a1.source = 'Direct Input';
    const rep1 = createScanReport(a1);
    history.unshift(rep1);

    // Scan 2: Benign QR
    const a2 = analyzeLink('https://portal.campus.example/notice');
    a2.source = 'QR Code';
    const rep2 = createScanReport(a2);
    history.unshift(rep2);

    // Scan 3: Plain-text QR
    const a3 = {
      input: 'LinkSentinel offline test: plain text only.',
      source: 'QR Code (Text)',
      verdict: VERDICTS.NO_RULES_TRIGGERED,
      summary: 'Inert plain text QR payload.',
      triggeredCount: 0,
      triggeredRules: [],
      timestamp: new Date().toISOString()
    };
    const rep3 = createScanReport(a3);
    history.unshift(rep3);

    // Verify history indexing: accessing scan 1 (older scan) returns scan 1's report, NOT scan 3 (latest)
    const retrievedRep1 = history.find(entry => entry.id === rep1.id);
    assert('History lookup returns specific scan by unique ID', retrievedRep1 && retrievedRep1.id === rep1.id);
    assert('Retrieved scan 1 preserves original payload', retrievedRep1.originalInput === 'https://paypal.com@evil.example/login');
    assert('Retrieved scan 1 preserves verdict and score', retrievedRep1.verdict === VERDICTS.SUSPICIOUS && retrievedRep1.calculatedScore >= 60);

    // Generate JSON and PDF from the retrieved historical scan
    const rep1Json = JSON.parse(JSON.stringify(retrievedRep1));
    const rep1PdfBytes = generateOfflinePdfBuffer(retrievedRep1);
    const rep1PdfText = new TextDecoder().decode(rep1PdfBytes);

    assert('JSON export matches retrieved scan ID', rep1Json.id === rep1.id);
    assert('JSON export matches retrieved scan verdict', rep1Json.verdict === rep1.verdict);
    assert('PDF export text contains retrieved scan ID', rep1PdfText.includes(rep1.id));
    assert('PDF export text contains retrieved scan payload', rep1PdfText.includes('paypal.com@evil.example/login'));
    assert('PDF export text does NOT contain latest scan payload', !rep1PdfText.includes('plain text only'));
  } catch (err) {
    assert('Consistency Across Scanning, History, PDF, and JSON', false, { error: err.message });
  }

  // 10. escapeHtml Helper Robustness & XSS Neutralization
  try {
    const rawXss = '<script>alert("xss")</script>&"\'';
    const escaped = escapeHtml(rawXss);
    assert('escapeHtml neutralizes angle brackets', !escaped.includes('<') && !escaped.includes('>'));
    assert('escapeHtml escapes ampersand', escaped.includes('&amp;'));
    assert('escapeHtml escapes quotes', escaped.includes('&quot;') && escaped.includes('&#39;'));
    assert('escapeHtml handles non-string safely', escapeHtml(123) === '123' && escapeHtml(null) === '');
  } catch (err) {
    assert('escapeHtml Helper Robustness', false, { error: err.message });
  }

  return results;
}
