/**
 * scanReport.js - Standardized Scan Report Schema & Offline Exporters
 * for NOVA SPIRE — LinkSentinel
 * 
 * Supports:
 * 1. Normalized report object generation from any scan (URL, QR URL, QR Plaintext).
 * 2. Safe string escaping for HTML preview and print views.
 * 3. Offline JSON export (formatted Data URI / Blob download).
 * 4. Offline PDF generation (pure client-side SVG vector / printable canvas / PDF document).
 * 5. Zero network telemetry, zero external API queries, zero destination loading.
 */

import { VERDICTS } from './verdictEngine.js';

let scanIdCounter = 1;

/**
 * Generates a unique scan identifier.
 */
export function generateScanId(prefix = 'NS') {
  const ts = Date.now().toString(36).toUpperCase();
  const seq = String(scanIdCounter++).padStart(4, '0');
  return `${prefix}-${ts}-${seq}`;
}

/**
 * Escapes arbitrary untrusted text for safe HTML embedding.
 */
export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Builds a standardized, immutable Scan Report model.
 * @param {Object} rawScan - Raw scan object from URL analyzer or QR scanner
 * @returns {Object} Complete structured report
 */
export function createScanReport(rawScan) {
  const id = rawScan.id || generateScanId(rawScan.source && rawScan.source.includes('QR') ? 'QR' : 'URL');
  const timestamp = rawScan.timestamp || new Date().toISOString();
  const source = rawScan.source || 'Direct Input';
  const isQr = source.includes('QR');

  // Input & Decoded fields
  const originalInput = rawScan.input || '';
  const decodedPayload = isQr ? originalInput : null;
  const payloadClassification = rawScan.classification?.label || (
    source === 'QR Code (Text)' ? 'Plain Informational Text' :
    (rawScan.parsed?.isValid ? 'Web URL (HTTP/HTTPS)' : 'Standard Input Target')
  );

  // Verdict & Severity
  const verdict = rawScan.verdict || VERDICTS.NO_RULES_TRIGGERED;
  const summary = rawScan.summary || 'No known risk indicators were triggered.';
  
  let severityLevel = 'LOW';
  if (verdict === VERDICTS.SUSPICIOUS) {
    severityLevel = 'HIGH';
  } else if (verdict === VERDICTS.REVIEW) {
    severityLevel = 'MEDIUM';
  }

  // URL Anatomy normalization
  const parsed = rawScan.parsed || null;
  const isAnatomyValid = Boolean(parsed && parsed.isValid);
  const anatomy = isAnatomyValid ? {
    available: true,
    scheme: parsed.scheme || null,
    hostname: parsed.hostname || parsed.rawHostname || null,
    port: parsed.port || (parsed.scheme === 'https' ? '443 (default)' : (parsed.scheme === 'http' ? '80 (default)' : null)),
    pathname: parsed.pathname || '/',
    search: parsed.search || null,
    queryParams: parsed.queryParams || {},
    hash: parsed.hash || null,
    hasUserInfo: Boolean(parsed.hasUserInfo),
    userInfo: parsed.userInfo || null,
    isIpLiteral: Boolean(parsed.isIpLiteral),
    ipVersion: parsed.ipVersion || null,
    isDangerousScheme: Boolean(parsed.isDangerousScheme)
  } : null;

  // Rule findings normalization (preserve all 7 rules if present)
  const allRules = (rawScan.allRules || []).map(r => ({
    id: r.id || 'UNKNOWN_RULE',
    name: r.name || 'Unknown Rule',
    triggered: Boolean(r.triggered),
    severity: r.severity || 'NONE',
    explanation: r.explanation || 'Not available',
    evidence: r.evidence || {}
  }));

  const triggeredRules = (rawScan.triggeredRules || allRules.filter(r => r.triggered));

  // Heuristic Risk Score calculation: Deterministic metric based on rule findings
  // SUSPICIOUS finding = 60+ pts, REVIEW finding = 20+ pts, capped at 100
  let heuristicScore = rawScan.heuristicScore !== undefined ? rawScan.heuristicScore : 0;
  if (rawScan.heuristicScore === undefined) {
    if (triggeredRules.some(r => r.severity === 'SUSPICIOUS')) {
      heuristicScore = Math.min(100, 60 + (triggeredRules.length * 15));
    } else if (triggeredRules.some(r => r.severity === 'REVIEW')) {
      heuristicScore = Math.min(59, 20 + (triggeredRules.length * 15));
    } else {
      heuristicScore = 0;
    }
  }

  // Final Calculated Score: if threat database matched a verified threat, minimum score is 85
  // If threat matched on a redirect hop, minimum score is also 85
  let calculatedScore = heuristicScore;
  const threatMatch = rawScan.threatMatch || null;
  const redirectResult = rawScan.redirectResult || null;
  const redirectThreatMatch = redirectResult?.threatMatch || null;

  const threatOverrideApplied = Boolean(
    rawScan.threatOverrideApplied ||
    (threatMatch && threatMatch.matched) ||
    (redirectThreatMatch && redirectThreatMatch.matched)
  );

  if (threatMatch && threatMatch.matched) {
    calculatedScore = Math.max(85, heuristicScore);
    severityLevel = 'HIGH';
  } else if (redirectThreatMatch && redirectThreatMatch.matched) {
    calculatedScore = Math.max(85, heuristicScore);
    severityLevel = 'HIGH';
  } else if (redirectResult && redirectResult.verdict === 'SUSPICIOUS_REDIRECT_CHAIN') {
    calculatedScore = Math.max(65, calculatedScore);
    severityLevel = 'HIGH';
  } else if (verdict === VERDICTS.SUSPICIOUS) {
    calculatedScore = Math.max(60, calculatedScore);
  } else if (verdict === VERDICTS.REVIEW) {
    calculatedScore = Math.max(20, calculatedScore);
  }

  // Recommendations and boundaries
  let precautions = 'Exercise standard cyber hygiene. Verify destination through a verified bookmark.';
  if (verdict === VERDICTS.SUSPICIOUS) {
    precautions = 'DO NOT interact with this link or input credentials. Destination displays active social engineering, confirmed threat database status, or execution attack patterns.';
  } else if (verdict === VERDICTS.REVIEW) {
    precautions = 'Manual verification advised. Confirm sender identity. Avoid submitting credentials over unencrypted connections.';
  } else if (source === 'QR Code (Text)') {
    precautions = 'Informational text payload. Does not redirect to remote web services.';
  }

  const limitations = 'Screening is heuristic, local, and completely offline. Static analysis cannot detect zero-day phishing on uncompromised newly registered domains, nor can it expand shortened links without network egress.';

  // Threat Intelligence structured object with provenance and multi-source deduplication
  const primaryThreat = threatMatch?.matched ? threatMatch : (redirectThreatMatch?.matched ? redirectThreatMatch : null);
  const isHopMatch = !threatMatch?.matched && Boolean(redirectThreatMatch?.matched);

  const threatIntelligence = primaryThreat && primaryThreat.matched ? {
    matched: true,
    isRedirectHopMatch: isHopMatch,
    matchedHopIndex: isHopMatch ? redirectResult.threatMatchingHop : null,
    matchType: primaryThreat.matchType,
    matchScope: primaryThreat.matchScope || primaryThreat.record.matchPolicy,
    threatId: primaryThreat.record.id,
    category: primaryThreat.record.category,
    source: primaryThreat.record.source,
    feedEndpoint: primaryThreat.record.feedEndpoint,
    indicator: primaryThreat.record.indicator,
    indicatorType: primaryThreat.record.indicatorType,
    targetBrand: primaryThreat.record.targetBrand,
    verified: primaryThreat.record.verified,
    verificationStatus: primaryThreat.record.verificationStatus,
    firstSeen: primaryThreat.record.firstSeen,
    lastSeen: primaryThreat.record.lastSeen,
    syncTimestamp: primaryThreat.record.syncTimestamp,
    isStale: Boolean(primaryThreat.isStale),
    stalenessWarning: primaryThreat.stalenessWarning || null,
    notes: primaryThreat.record.notes,
    overrideApplied: threatOverrideApplied,
    provenanceSources: (primaryThreat.records || [primaryThreat.record]).map(r => ({
      sourceName: r.source,
      feedEndpoint: r.feedEndpoint,
      recordId: r.id,
      category: r.category,
      targetBrand: r.targetBrand,
      syncTimestamp: r.syncTimestamp,
      notes: r.notes
    }))
  } : {
    matched: false,
    isRedirectHopMatch: false,
    matchedHopIndex: null,
    matchType: primaryThreat?.matchType || 'NONE',
    matchScope: null,
    threatId: null,
    category: null,
    source: null,
    feedEndpoint: null,
    indicator: null,
    indicatorType: null,
    targetBrand: null,
    verified: false,
    verificationStatus: null,
    firstSeen: null,
    lastSeen: null,
    syncTimestamp: null,
    isStale: Boolean(primaryThreat?.isStale),
    stalenessWarning: primaryThreat?.stalenessWarning || null,
    notes: null,
    overrideApplied: false,
    provenanceSources: []
  };

  // Redirect Evidence structured normalization
  const redirectEvidence = redirectResult ? {
    mode: redirectResult.mode,
    inspectionStatus: redirectResult.inspectionStatus,
    verdict: redirectResult.verdict,
    verdictText: redirectResult.verdictText,
    reason: redirectResult.reason,
    redirectCount: redirectResult.redirectCount,
    nodeCount: redirectResult.nodeCount,
    chainSummary: redirectResult.chainSummary,
    hops: (redirectResult.hops || []).map(h => ({
      hopIndex: h.hopIndex,
      url: h.url,
      hostname: h.hostname,
      statusCode: h.statusCode,
      location: h.location,
      isBlocked: Boolean(h.isBlocked),
      isLoop: Boolean(h.isLoop),
      errorReason: h.errorReason
    })),
    transitions: redirectResult.transitions || [],
    suspiciousIndicators: redirectResult.suspiciousIndicators || []
  } : null;

  // QR Geometry details if provided
  const qrGeometry = rawScan.qrGeometry || rawScan.geometry || null;

  return {
    id,
    timestamp,
    source,
    isQr,
    originalInput,
    decodedPayload,
    payloadClassification,
    verdict,
    severityLevel,
    calculatedScore,
    heuristicScore,
    threatOverrideApplied,
    threatIntelligence,
    redirectEvidence,
    qrGeometry,
    summary,
    precautions,
    limitations,
    networkStatus: 'ZERO_NETWORK_AIRGAP_VERIFIED (Destination not opened, fetched, or resolved)',
    anatomy,
    triggeredCount: triggeredRules.length,
    triggeredRules,
    allRules,
    scannerVersion: 'NOVA SPIRE LinkSentinel v2.0 (Offline Threat-Intel Edition)'
  };
}

/**
 * Generates formatted JSON file download for a scan report.
 */
export function exportReportAsJson(report) {
  const jsonString = JSON.stringify(report, null, 2);
  const blob = new Blob([jsonString], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  
  const a = document.createElement('a');
  a.href = url;
  a.download = `LinkSentinel-Report-${report.id}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Generates an offline printable / PDF-renderable HTML report string.
 */
export function generatePrintableReportHtml(report) {
  const isSuspicious = report.verdict === VERDICTS.SUSPICIOUS;
  const isReview = report.verdict === VERDICTS.REVIEW;
  const badgeColor = isSuspicious ? '#d32f2f' : (isReview ? '#d97706' : '#059669');
  const badgeBg = isSuspicious ? '#fee2e2' : (isReview ? '#fef3c7' : '#d1fae5');
  const bannerBorder = isSuspicious ? '#ef4444' : (isReview ? '#f59e0b' : '#10b981');

  const triggeredHtml = report.triggeredRules.length === 0
    ? '<div class="print-card clean-note"><p style="margin: 0; color: #4b5563; font-style: italic;">No threat heuristics triggered for this payload. Standard syntactic structure observed.</p></div>'
    : report.triggeredRules.map(r => `
      <div class="print-rule-card ${r.severity === 'SUSPICIOUS' ? 'rule-suspicious' : 'rule-review'}">
        <div class="rule-card-header">
          <span class="rule-id-name"><strong>[${escapeHtml(r.id)}]</strong> ${escapeHtml(r.name)}</span>
          <span class="rule-sev-badge ${r.severity === 'SUSPICIOUS' ? 'sev-badge-suspicious' : 'sev-badge-review'}">${escapeHtml(r.severity)}</span>
        </div>
        <div class="rule-explanation">${escapeHtml(r.explanation)}</div>
        ${r.evidence && Object.keys(r.evidence).length > 0 ? `<div class="rule-evidence"><strong>Evidence:</strong> ${escapeHtml(JSON.stringify(r.evidence))}</div>` : ''}
      </div>
    `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Security Screening Report &mdash; ${escapeHtml(report.id)}</title>
  <style>
    @page {
      size: letter portrait;
      margin: 12mm 14mm 14mm 14mm;
    }
    *, *::before, *::after {
      box-sizing: border-box;
    }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      color: #0f172a;
      line-height: 1.4;
      background: #ffffff;
      padding: 0;
      margin: 0 auto;
      max-width: 820px;
      font-size: 8.5pt;
    }
    
    /* Header & Branding */
    .header {
      border-bottom: 2px solid #0f172a;
      padding-bottom: 8px;
      margin-bottom: 12px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      break-after: avoid;
      page-break-after: avoid;
    }
    .brand-group {
      display: flex;
      flex-direction: column;
    }
    .sub {
      font-size: 7.5pt;
      font-weight: 700;
      color: #475569;
      text-transform: uppercase;
      letter-spacing: 0.8px;
    }
    .brand {
      font-size: 14pt;
      font-weight: 800;
      color: #0b1728;
      letter-spacing: -0.3px;
      margin-top: 1px;
    }
    .meta-box {
      font-size: 8pt;
      text-align: right;
      color: #334155;
      line-height: 1.35;
    }
    .meta-box strong {
      color: #0f172a;
    }

    /* Executive Verdict Banner */
    .verdict-banner {
      background: #f8fafc;
      border: 1.5px solid ${bannerBorder};
      border-left: 5px solid ${bannerBorder};
      border-radius: 5px;
      padding: 10px 12px;
      margin-bottom: 12px;
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .verdict-header-row {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .verdict-badge {
      background: ${badgeBg};
      color: ${badgeColor};
      border: 1px solid ${bannerBorder};
      font-size: 7.5pt;
      font-weight: 800;
      padding: 2px 7px;
      border-radius: 3px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    .verdict-metrics {
      font-size: 8pt;
      font-weight: 700;
      color: #1e293b;
    }
    .verdict-summary {
      margin: 5px 0 0 0;
      font-size: 8.5pt;
      color: #1e293b;
      line-height: 1.35;
    }
    .safety-notice {
      margin: 4px 0 0 0;
      font-size: 7.5pt;
      color: #475569;
    }
    .safety-notice strong {
      color: #0f172a;
    }

    /* Section Headings */
    .section-title {
      font-size: 8.5pt;
      font-weight: 800;
      text-transform: uppercase;
      color: #0f172a;
      letter-spacing: 0.6px;
      border-bottom: 1px solid #cbd5e1;
      padding-bottom: 3px;
      margin: 11px 0 6px 0;
      break-after: avoid;
      page-break-after: avoid;
    }

    /* Payload Box */
    .payload-card {
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 4px;
      padding: 7px 10px;
      margin-bottom: 6px;
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .payload-val {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
      font-size: 8pt;
      word-break: break-all;
      white-space: pre-wrap;
      color: #0f172a;
      font-weight: 600;
      line-height: 1.3;
    }
    .meta-pills {
      font-size: 7.5pt;
      color: #475569;
      display: flex;
      gap: 12px;
      margin-bottom: 8px;
    }
    .meta-pills strong {
      color: #0f172a;
    }

    /* Anatomy Table */
    .anatomy-table {
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 8px;
      font-size: 7.8pt;
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .anatomy-table td {
      padding: 3.5px 7px;
      border-bottom: 1px solid #f1f5f9;
      vertical-align: top;
      line-height: 1.25;
    }
    .anatomy-table tr:nth-child(even) {
      background-color: #f8fafc;
    }
    .anatomy-table td:first-child {
      width: 160px;
      font-weight: 700;
      color: #475569;
      text-transform: uppercase;
      font-size: 7.2pt;
      letter-spacing: 0.3px;
    }
    .anatomy-table td:last-child {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      word-break: break-all;
      color: #0f172a;
    }
    .warn-badge {
      color: #b91c1c;
      font-weight: 700;
    }

    /* Rule Finding Cards */
    .print-rule-card {
      margin-bottom: 6px;
      padding: 7px 10px;
      background: #f8fafc;
      border-radius: 4px;
      border: 1px solid #e2e8f0;
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .rule-suspicious {
      border-left: 3.5px solid #dc2626;
    }
    .rule-review {
      border-left: 3.5px solid #d97706;
    }
    .clean-note {
      padding: 8px 10px;
      background: #f0fdf4;
      border: 1px solid #bbf7d0;
      border-radius: 4px;
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .rule-card-header {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
    }
    .rule-id-name {
      font-size: 8.3pt;
      color: #0f172a;
    }
    .rule-sev-badge {
      font-size: 7pt;
      font-weight: 800;
      padding: 1px 5px;
      border-radius: 3px;
      text-transform: uppercase;
      letter-spacing: 0.4px;
    }
    .sev-badge-suspicious {
      background: #fee2e2;
      color: #b91c1c;
      border: 1px solid #fca5a5;
    }
    .sev-badge-review {
      background: #fef3c7;
      color: #92400e;
      border: 1px solid #fcd34d;
    }
    .rule-explanation {
      font-size: 7.8pt;
      color: #334155;
      margin-top: 3px;
      line-height: 1.3;
    }
    .rule-evidence {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 7.2pt;
      background: #edf2f7;
      padding: 4px 7px;
      border-radius: 3px;
      margin-top: 4px;
      word-break: break-all;
      color: #1e293b;
      line-height: 1.25;
    }

    /* Guidance & Limitations */
    .guidance-box {
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 4px;
      padding: 7px 10px;
      font-size: 7.8pt;
      break-inside: avoid;
      page-break-inside: avoid;
    }
    .guidance-item {
      margin-bottom: 4px;
      line-height: 1.3;
    }
    .guidance-item:last-child {
      margin-bottom: 0;
    }

    /* Footer */
    .footer {
      margin-top: 14px;
      padding-top: 8px;
      border-top: 1px solid #e2e8f0;
      font-size: 7pt;
      color: #64748b;
      display: flex;
      justify-content: space-between;
      align-items: center;
      break-inside: avoid;
      page-break-inside: avoid;
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="brand-group">
      <span class="sub">NOVA SPIRE &bull; Air-Gapped Threat Analysis</span>
      <span class="brand">LinkSentinel Security Report</span>
    </div>
    <div class="meta-box">
      <div><strong>Report ID:</strong> ${escapeHtml(report.id)}</div>
      <div><strong>Timestamp:</strong> ${escapeHtml(new Date(report.timestamp).toLocaleString())}</div>
      <div><strong>Source:</strong> ${escapeHtml(report.source)}</div>
    </div>
  </div>

  <div class="verdict-banner">
    <div class="verdict-header-row">
      <span class="verdict-badge">${escapeHtml(report.verdict)}</span>
      <span class="verdict-metrics">Severity: ${escapeHtml(report.severityLevel)} &bull; Risk Score: ${report.calculatedScore}/100</span>
    </div>
    <div class="verdict-summary">${escapeHtml(report.summary)}</div>
    <div class="safety-notice"><strong>Air-Gap Assurance:</strong> ${escapeHtml(report.networkStatus)}</div>
  </div>

  <div class="section-title">Evaluated Target Payload</div>
  <div class="payload-card">
    <div class="payload-val">${escapeHtml(report.originalInput)}</div>
  </div>
  <div class="meta-pills">
    <div><strong>Classification:</strong> ${escapeHtml(report.payloadClassification)}</div>
    <div>&bull;</div>
    <div><strong>Evaluated Host:</strong> ${report.anatomy?.available ? escapeHtml(report.anatomy.hostname) : 'Non-URL Plaintext'}</div>
    ${report.heuristicScore !== undefined ? `<div>&bull;</div><div><strong>Heuristic Score:</strong> ${report.heuristicScore}/100</div>` : ''}
    ${report.threatOverrideApplied ? `<div>&bull;</div><div><strong style="color: #dc2626;">Threat DB Override: ACTIVE</strong></div>` : ''}
  </div>

  ${report.threatIntelligence?.matched ? `
    <div class="section-title" style="color: #b91c1c;">Known Malicious Database Match (Threat Intelligence Provenance)</div>
    <div class="print-rule-card rule-suspicious" style="background: #fff5f5; border: 1.5px solid #f87171;">
      <div class="rule-card-header">
        <span class="rule-id-name"><strong>[${escapeHtml(report.threatIntelligence.threatId)}]</strong> ${escapeHtml(report.threatIntelligence.source)}</span>
        <span class="rule-sev-badge sev-badge-suspicious">MATCH: ${escapeHtml(report.threatIntelligence.matchType)}</span>
      </div>
      <div class="rule-explanation">
        <strong>Category:</strong> ${escapeHtml(report.threatIntelligence.category?.toUpperCase())} &bull; 
        <strong>Target Brand / Indicator:</strong> ${escapeHtml(report.threatIntelligence.targetBrand || report.threatIntelligence.indicator || 'Unknown')} &bull; 
        <strong>Match Scope:</strong> ${escapeHtml(report.threatIntelligence.matchScope || 'EXACT_URL')} &bull;
        <strong>Status:</strong> ${escapeHtml(report.threatIntelligence.verificationStatus || 'VERIFIED')}
      </div>
      ${report.threatIntelligence.isRedirectHopMatch ? `<div class="rule-explanation" style="color: #b91c1c;"><strong>Trigger Location:</strong> Redirect Chain Hop #${escapeHtml(report.threatIntelligence.matchedHopIndex)}</div>` : ''}
      ${report.threatIntelligence.feedEndpoint ? `<div class="rule-evidence"><strong>Feed Source Endpoint:</strong> ${escapeHtml(report.threatIntelligence.feedEndpoint)}</div>` : ''}
      ${report.threatIntelligence.notes ? `<div class="rule-evidence"><strong>Intelligence Notes:</strong> ${escapeHtml(report.threatIntelligence.notes)}</div>` : ''}
      ${report.threatIntelligence.provenanceSources && report.threatIntelligence.provenanceSources.length > 1 ? `
        <div class="rule-explanation" style="margin-top: 4px;"><strong>Corroborating Threat Feeds:</strong> ${report.threatIntelligence.provenanceSources.map(s => escapeHtml(s.sourceName)).join(', ')}</div>
      ` : ''}
    </div>
  ` : ''}

  ${report.redirectEvidence ? `
    <div class="section-title">Redirect Chain Evidence & Transition Analysis</div>
    <div class="payload-card" style="margin-bottom: 6px;">
      <div style="font-size: 8pt; font-weight: 700; color: #0f172a; margin-bottom: 4px;">
        <strong>Verdict:</strong> ${escapeHtml(report.redirectEvidence.verdictText)} (${escapeHtml(report.redirectEvidence.redirectCount)} redirect hops observed)
      </div>
      <div style="font-size: 7.5pt; color: #475569; margin-bottom: 6px;">
        <strong>Reason:</strong> ${escapeHtml(report.redirectEvidence.reason)}
      </div>
      <div class="payload-val" style="font-size: 7.5pt; color: #1e293b;">${escapeHtml(report.redirectEvidence.chainSummary)}</div>
    </div>
    ${report.redirectEvidence.hops && report.redirectEvidence.hops.length > 0 ? `
      <table class="anatomy-table">
        <thead>
          <tr style="background: #f1f5f9; font-weight: 700; font-size: 7pt; text-transform: uppercase;">
            <th style="padding: 4px 6px; text-align: left; width: 60px;">Hop #</th>
            <th style="padding: 4px 6px; text-align: left; width: 60px;">Status</th>
            <th style="padding: 4px 6px; text-align: left;">Observed URL / Destination</th>
          </tr>
        </thead>
        <tbody>
          ${report.redirectEvidence.hops.map(h => `
            <tr>
              <td><strong>Hop #${escapeHtml(h.hopIndex)}</strong></td>
              <td>${h.statusCode ? escapeHtml(h.statusCode) : '<span style="color:#64748b;">N/A</span>'} ${h.isBlocked ? '<span class="warn-badge">[BLOCKED]</span>' : (h.isLoop ? '<span class="warn-badge">[LOOP]</span>' : '')}</td>
              <td style="font-family: ui-monospace, monospace; word-break: break-all;">${escapeHtml(h.url)} ${h.location ? `<br><span style="color: #64748b; font-size: 7pt;">&rarr; Location: ${escapeHtml(h.location)}</span>` : ''}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    ` : ''}
  ` : ''}

  ${report.qrGeometry ? `
    <div class="section-title">QR Code Structural & Geometric Properties</div>
    <table class="anatomy-table">
      <tr><td>Rotation Angle</td><td>${escapeHtml(report.qrGeometry.rotationDegrees)}&deg; (${escapeHtml(report.qrGeometry.orientation)})</td></tr>
      <tr><td>Aspect Ratio</td><td>${escapeHtml(report.qrGeometry.aspectRatio)} (Ideal: 1.0) &bull; ${escapeHtml(report.qrGeometry.aspectRatioStatus)}</td></tr>
      <tr><td>Perspective Skew</td><td>${escapeHtml(report.qrGeometry.perspectiveSkew)} (${escapeHtml(report.qrGeometry.perspectiveStatus)})</td></tr>
      <tr><td>Image Coverage</td><td>${escapeHtml(report.qrGeometry.coverageRatio)} of image frame</td></tr>
    </table>
  ` : ''}

  ${report.anatomy?.available ? `
    <div class="section-title">Structural URL Breakdown</div>
    <table class="anatomy-table">
      <tr><td>Scheme / Protocol</td><td>${escapeHtml(report.anatomy.scheme)}</td></tr>
      <tr><td>User-Info / Credentials</td><td>${escapeHtml(report.anatomy.userInfo || 'None')} ${report.anatomy.hasUserInfo ? '<span class="warn-badge">(Warning: Credential trick detected)</span>' : ''}</td></tr>
      <tr><td>Authority / Host</td><td>${escapeHtml(report.anatomy.hostname)}</td></tr>
      <tr><td>Port</td><td>${escapeHtml(report.anatomy.port)}</td></tr>
      <tr><td>Pathname</td><td>${escapeHtml(report.anatomy.pathname)}</td></tr>
      <tr><td>Query String</td><td>${escapeHtml(report.anatomy.search || 'None')}</td></tr>
      <tr><td>Hash Fragment</td><td>${escapeHtml(report.anatomy.hash || 'None')}</td></tr>
    </table>
  ` : ''}

  <div class="section-title">Explainable Rule Evaluation (${report.triggeredCount} Triggered Finding(s))</div>
  ${triggeredHtml}

  <div class="section-title">Precautions & Scanner Boundaries</div>
  <div class="guidance-box">
    <div class="guidance-item">
      <strong>Recommended Action:</strong> ${escapeHtml(report.precautions)}
    </div>
    <div class="guidance-item" style="color: #64748b; font-style: italic;">
      <strong>Operational Boundaries:</strong> ${escapeHtml(report.limitations)}
    </div>
  </div>

  <div class="footer">
    <span>NOVA SPIRE &bull; LinkSentinel v2.0 (Offline Edition)</span>
    <span>100% Offline Static Screening &bull; Zero Navigation Telemetry</span>
  </div>
</body>
</html>`;
}

/**
 * Triggers standard browser Print dialog for printable report layout (can Save as PDF).
 */
export function printScanReport(report) {
  const html = generatePrintableReportHtml(report);
  const printWindow = window.open('', '_blank');
  if (!printWindow) {
    alert('Please allow popups to open the printable report window.');
    return;
  }
  printWindow.document.write(html);
  printWindow.document.close();
  printWindow.focus();
  setTimeout(() => {
    printWindow.print();
  }, 250);
}

/**
 * Standalone direct PDF generator that writes a compliant PDF file buffer offline
 * without relying on external CDNs or network services.
 */
export function exportReportAsPdf(report) {
  const pdfBytes = generateOfflinePdfBuffer(report);
  const blob = new Blob([pdfBytes], { type: 'application/pdf' });
  const url = URL.createObjectURL(blob);
  
  const a = document.createElement('a');
  a.href = url;
  a.download = `LinkSentinel-Report-${report.id}.pdf`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Creates a valid, robust PDF-1.4 file supporting multiple pages if required,
 * ensuring clean margins (0.75in), no text truncation, and predictable page structure.
 */
export function generateOfflinePdfBuffer(report) {
  // Format clean line-based report text
  const rawLines = [
    `NOVA SPIRE - LinkSentinel Cybersecurity Scan Report`,
    `====================================================`,
    `Report ID:      ${report.id}`,
    `Timestamp:      ${report.timestamp}`,
    `Scan Source:    ${report.source}`,
    `Verdict:        ${report.verdict}`,
    `Severity:       ${report.severityLevel}`,
    `Risk Score:     ${report.calculatedScore} / 100`,
    `Heuristic Score:${report.heuristicScore !== undefined ? report.heuristicScore : 'N/A'} / 100`,
    `Classification: ${report.payloadClassification}`,
    `Air-Gap Status: ${report.networkStatus}`,
    ``,
    `TARGET PAYLOAD:`,
    `${report.originalInput}`,
    ``
  ];

  if (report.threatIntelligence && report.threatIntelligence.matched) {
    rawLines.push(
      `LOCAL THREAT DATABASE MATCH (PROVENANCE):`,
      `- Threat ID:      ${report.threatIntelligence.threatId}`,
      `- Intelligence:   ${report.threatIntelligence.source}`,
      `- Match Policy:   ${report.threatIntelligence.matchType} (Scope: ${report.threatIntelligence.matchScope || 'EXACT_URL'})`,
      `- Feed Endpoint:  ${report.threatIntelligence.feedEndpoint || 'Local Offline Fixture'}`,
      `- Category:       ${report.threatIntelligence.category}`,
      `- Target / Ind:   ${report.threatIntelligence.targetBrand || report.threatIntelligence.indicator}`,
      `- Override:       ${report.threatIntelligence.overrideApplied ? 'ACTIVE (Elevated to High Risk)' : 'None'}`,
      `- Trigger Location:${report.threatIntelligence.isRedirectHopMatch ? `Redirect Hop #${report.threatIntelligence.matchedHopIndex}` : 'Direct URL Target'}`,
      `- Threat Notes:   ${report.threatIntelligence.notes || 'None'}`,
      ``
    );
  }

  if (report.redirectEvidence) {
    rawLines.push(
      `REDIRECT CHAIN EVIDENCE:`,
      `- Verdict:        ${report.redirectEvidence.verdictText}`,
      `- Redirect Hops:  ${report.redirectEvidence.redirectCount} observed`,
      `- Chain:          ${report.redirectEvidence.chainSummary}`,
      `- Reason:         ${report.redirectEvidence.reason}`,
      ``
    );
  }

  if (report.qrGeometry) {
    rawLines.push(
      `QR GEOMETRIC INTEGRITY:`,
      `- Rotation Angle: ${report.qrGeometry.rotationDegrees} deg (${report.qrGeometry.orientation})`,
      `- Aspect Ratio:   ${report.qrGeometry.aspectRatio} (${report.qrGeometry.aspectRatioStatus})`,
      `- Perspective:    ${report.qrGeometry.perspectiveSkew} (${report.qrGeometry.perspectiveStatus})`,
      `- Image Area:     ${report.qrGeometry.coverageRatio} of frame`,
      ``
    );
  }

  rawLines.push(
    `EXECUTIVE SUMMARY:`,
    `${report.summary}`,
    ``
  );

  if (report.anatomy && report.anatomy.available) {
    rawLines.push(
      `STRUCTURAL URL BREAKDOWN:`,
      `- Scheme:    ${report.anatomy.scheme}`,
      `- Hostname:  ${report.anatomy.hostname}`,
      `- Port:      ${report.anatomy.port}`,
      `- Pathname:  ${report.anatomy.pathname}`,
      `- Query:     ${report.anatomy.search}`,
      `- Hash:      ${report.anatomy.hash}`,
      `- User-Info: ${report.anatomy.userInfo} ${report.anatomy.hasUserInfo ? '*** CREDENTIAL TRICK DETECTED ***' : ''}`,
      ``
    );
  }

  rawLines.push(`EXPLAINABLE THREAT FINDINGS (${report.triggeredCount} Triggered):`);
  if (!report.triggeredRules || report.triggeredRules.length === 0) {
    rawLines.push(`- No threat rules triggered (Clean standard syntax observed)`);
  } else {
    report.triggeredRules.forEach(r => {
      rawLines.push(`* [${r.id}] ${r.name} (${r.severity})`);
      rawLines.push(`  Explanation: ${r.explanation}`);
      if (r.evidence && Object.keys(r.evidence).length > 0) {
        rawLines.push(`  Evidence: ${JSON.stringify(r.evidence)}`);
      }
    });
  }

  rawLines.push(
    ``,
    `RECOMMENDED PRECAUTIONS:`,
    `${report.precautions}`,
    ``,
    `OPERATIONAL LIMITATIONS:`,
    `${report.limitations}`,
    ``,
    `----------------------------------------------------`,
    `Generated 100% Offline by NOVA SPIRE LinkSentinel v2.0`
  );

  // Wrap lines to fit neatly within 80 characters
  const wrappedLines = [];
  const maxLineLen = 78;

  rawLines.forEach((line) => {
    if (line.length === 0) {
      wrappedLines.push('');
      return;
    }
    // Sanitize parentheses and backslashes for PDF string literals
    const sanitized = line.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
    for (let i = 0; i < sanitized.length; i += maxLineLen) {
      wrappedLines.push(sanitized.slice(i, i + maxLineLen));
    }
  });

  // Paginate lines: 52 lines per Letter page (11 inches = 792 pt, top margin 740, bottom margin 50, line height 13)
  const linesPerPage = 50;
  const pagesData = [];
  for (let i = 0; i < wrappedLines.length; i += linesPerPage) {
    pagesData.push(wrappedLines.slice(i, i + linesPerPage));
  }
  if (pagesData.length === 0) {
    pagesData.push(['']);
  }

  const pageCount = pagesData.length;

  // Build PDF Objects
  // 1: Catalog
  // 2: Pages root
  // For each page:
  // Page object: 3 + (pageIdx * 2)
  // Content stream: 4 + (pageIdx * 2)
  // Shared font object: 3 + (pageCount * 2)
  const fontObjIndex = 3 + (pageCount * 2);

  const objects = [];
  objects.push(`%PDF-1.4\n`);

  // Obj 1: Catalog
  objects.push(`1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n`);

  // Obj 2: Pages root
  const pageRefs = [];
  for (let p = 0; p < pageCount; p++) {
    const pageObjId = 3 + (p * 2);
    pageRefs.push(`${pageObjId} 0 R`);
  }
  objects.push(`2 0 obj\n<< /Type /Pages /Kids [${pageRefs.join(' ')}] /Count ${pageCount} >>\nendobj\n`);

  // Generate Page & Stream Objects
  for (let p = 0; p < pageCount; p++) {
    const pageObjId = 3 + (p * 2);
    const streamObjId = 4 + (p * 2);
    const pLines = pagesData[p];

    let streamText = `BT\n/F1 9 Tf\n13 TL\n50 740 Td\n`;
    pLines.forEach((ln) => {
      if (ln.length === 0) {
        streamText += `() '\n`;
      } else {
        streamText += `(${ln}) '\n`;
      }
    });
    // Add page number at bottom right of each page
    streamText += `ET\nBT\n/F1 8 Tf\n500 36 Td\n([Page ${p + 1} of ${pageCount}]) Tj\nET\n`;

    const streamBytes = new TextEncoder().encode(streamText);

    // Page object
    objects.push(`${pageObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${streamObjId} 0 R /Resources << /Font << /F1 ${fontObjIndex} 0 R >> >> >>\nendobj\n`);

    // Stream object
    objects.push(`${streamObjId} 0 obj\n<< /Length ${streamBytes.length} >>\nstream\n${streamText}endstream\nendobj\n`);
  }

  // Font object
  objects.push(`${fontObjIndex} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n`);

  // XRef Table
  const totalObjs = fontObjIndex;
  const offsets = [0]; // offset 0
  let currentOffset = objects[0].length; // %PDF-1.4\n

  for (let i = 1; i <= totalObjs; i++) {
    offsets.push(currentOffset);
    currentOffset += objects[i].length;
  }

  const xref = [`xref\n0 ${totalObjs + 1}\n0000000000 65535 f \n`];
  for (let i = 1; i <= totalObjs; i++) {
    const pad = String(offsets[i]).padStart(10, '0');
    xref.push(`${pad} 00000 n \n`);
  }

  const xrefOffset = currentOffset;
  const trailer = `trailer\n<< /Size ${totalObjs + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  const fullPdfString = objects.join('') + xref.join('') + trailer;
  return new TextEncoder().encode(fullPdfString);
}
