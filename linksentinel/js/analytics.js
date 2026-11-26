/**
 * analytics.js - Security Analytics Computation & Aggregation
 * for NOVA SPIRE — LinkSentinel
 * 
 * Computes deterministic statistics directly from stored session scan records.
 * 100% offline, zero network telemetry, zero mock data.
 */

import { VERDICTS } from './verdictEngine.js';

/**
 * Computes comprehensive security analytics from scan history records.
 * @param {Array<Object>} history - Array of scan reports/records from state.history
 * @returns {Object} Computed metrics and aggregations
 */
export function computeSecurityAnalytics(history = []) {
  const records = Array.isArray(history) ? history : [];
  const totalScans = records.length;

  let safeCount = 0;
  let reviewCount = 0;
  let suspiciousCount = 0;
  let highRiskCount = 0; // calculatedScore >= 70 or SUSPICIOUS with severity HIGH
  let qrScanCount = 0;
  let urlScanCount = 0;

  // Breakdown counts by source
  const sourceBreakdown = {
    directUrl: 0,
    qrUrl: 0,
    qrText: 0
  };

  // Activity timeline / recent bucket aggregation
  const activityBuckets = [];

  records.forEach((rec) => {
    const verdict = rec.verdict;
    const isQr = Boolean(rec.isQr || (rec.source && rec.source.includes('QR')));
    const score = Number(rec.calculatedScore || 0);
    const severity = rec.severityLevel || 'LOW';

    // Outcome counts
    if (verdict === VERDICTS.SUSPICIOUS) {
      suspiciousCount++;
    } else if (verdict === VERDICTS.REVIEW) {
      reviewCount++;
    } else {
      safeCount++;
    }

    // High risk identification (deterministic threshold >= 70 or SUSPICIOUS)
    if (severity === 'HIGH' || score >= 70) {
      highRiskCount++;
    }

    // QR vs URL tracking
    if (isQr) {
      qrScanCount++;
      if (rec.source === 'QR Code (Text)') {
        sourceBreakdown.qrText++;
      } else {
        sourceBreakdown.qrUrl++;
      }
    } else {
      urlScanCount++;
      sourceBreakdown.directUrl++;
    }
  });

  // Calculate percentages safely (0 if empty)
  const safePct = totalScans > 0 ? Math.round((safeCount / totalScans) * 100) : 0;
  const reviewPct = totalScans > 0 ? Math.round((reviewCount / totalScans) * 100) : 0;
  const suspiciousPct = totalScans > 0 ? Math.round((suspiciousCount / totalScans) * 100) : 0;
  const qrPct = totalScans > 0 ? Math.round((qrScanCount / totalScans) * 100) : 0;
  const urlPct = totalScans > 0 ? Math.round((urlScanCount / totalScans) * 100) : 0;

  // Activity timeline: Group recent scans in chronological blocks (most recent 7 scans or session events)
  const recentTimeline = records.slice(0, 10).map((r, idx) => ({
    index: totalScans - idx,
    id: r.id || `SCAN-${idx + 1}`,
    time: r.timestamp ? new Date(r.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : 'Just now',
    source: r.source || 'Direct Input',
    isQr: Boolean(r.isQr || (r.source && r.source.includes('QR'))),
    verdict: r.verdict || VERDICTS.NO_RULES_TRIGGERED,
    score: Number(r.calculatedScore || 0),
    severity: r.severityLevel || 'LOW'
  }));

  return {
    totalScans,
    safeCount,
    reviewCount,
    suspiciousCount,
    highRiskCount,
    qrScanCount,
    urlScanCount,
    percentages: {
      safe: safePct,
      review: reviewPct,
      suspicious: suspiciousPct,
      qr: qrPct,
      url: urlPct
    },
    sourceBreakdown,
    recentTimeline
  };
}
