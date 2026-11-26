/**
 * intelligenceEngine.js - Offline Threat Intelligence Insights Engine
 * for NOVA SPIRE — LinkSentinel
 * 
 * Aggregates local patterns, rule frequencies, structural indicator categories,
 * and traceable supporting scan evidence from stored session scans.
 * 100% offline, zero network telemetry, zero mock data.
 */

import { RULE_CATALOG } from './ruleCatalog.js';

export const INDICATOR_CATEGORIES = {
  CREDENTIAL_TRICK: 'Credential & User-Info Deception',
  EXECUTION_VECTOR: 'Dangerous / Non-Web Scheme Execution',
  IP_AUTHENTICATION: 'IP Literal Destination',
  LOOKALIKE_HOMOGLYPH: 'Punycode / Homoglyph Brand Mimicry',
  URL_SHORTENER: 'Obfuscated URL Shortener Redirection',
  SUBDOMAIN_DECEPTION: 'Subdomain Brand Impersonation',
  INSECURE_TRANSPORT: 'Unencrypted Plaintext HTTP'
};

/**
 * Computes offline threat intelligence insights from scan history records.
 * @param {Array<Object>} history - Array of scan reports from state.history
 * @returns {Object} Intelligence insights model
 */
export function generateOfflineThreatIntelligence(history = []) {
  const records = Array.isArray(history) ? history : [];
  const totalScans = records.length;

  // Deduplicate records by unique ID to prevent double counting
  const uniqueRecordsMap = new Map();
  records.forEach((rec, idx) => {
    const id = rec.id || `REC-${idx}`;
    if (!uniqueRecordsMap.has(id)) {
      uniqueRecordsMap.set(id, rec);
    }
  });

  const uniqueScans = Array.from(uniqueRecordsMap.values());
  const uniqueScanCount = uniqueScans.length;

  // Track time range
  let earliestTime = null;
  let latestTime = null;

  uniqueScans.forEach(rec => {
    if (rec.timestamp) {
      const t = new Date(rec.timestamp).getTime();
      if (!isNaN(t)) {
        if (!earliestTime || t < earliestTime) earliestTime = t;
        if (!latestTime || t > latestTime) latestTime = t;
      }
    }
  });

  const timeRangeLabel = (earliestTime && latestTime)
    ? `${new Date(earliestTime).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} - ${new Date(latestTime).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
    : 'Current Session';

  // Rule frequency tracking (Count each rule AT MOST ONCE per unique scan)
  const ruleStats = new Map();
  RULE_CATALOG.forEach(r => {
    ruleStats.set(r.id, {
      id: r.id,
      name: r.name,
      category: r.category,
      severity: r.severity,
      count: 0,
      supportingScanIds: [],
      sampleEvidence: []
    });
  });

  // Structural indicator categories tracking
  const categoryStats = {
    [INDICATOR_CATEGORIES.CREDENTIAL_TRICK]: { category: INDICATOR_CATEGORIES.CREDENTIAL_TRICK, count: 0, scanIds: [] },
    [INDICATOR_CATEGORIES.EXECUTION_VECTOR]: { category: INDICATOR_CATEGORIES.EXECUTION_VECTOR, count: 0, scanIds: [] },
    [INDICATOR_CATEGORIES.IP_AUTHENTICATION]: { category: INDICATOR_CATEGORIES.IP_AUTHENTICATION, count: 0, scanIds: [] },
    [INDICATOR_CATEGORIES.LOOKALIKE_HOMOGLYPH]: { category: INDICATOR_CATEGORIES.LOOKALIKE_HOMOGLYPH, count: 0, scanIds: [] },
    [INDICATOR_CATEGORIES.URL_SHORTENER]: { category: INDICATOR_CATEGORIES.URL_SHORTENER, count: 0, scanIds: [] },
    [INDICATOR_CATEGORIES.SUBDOMAIN_DECEPTION]: { category: INDICATOR_CATEGORIES.SUBDOMAIN_DECEPTION, count: 0, scanIds: [] },
    [INDICATOR_CATEGORIES.INSECURE_TRANSPORT]: { category: INDICATOR_CATEGORIES.INSECURE_TRANSPORT, count: 0, scanIds: [] }
  };

  let scansWithFindingsCount = 0;

  // Iterate unique scans and tally triggers
  uniqueScans.forEach(scan => {
    const triggered = scan.triggeredRules || [];
    const triggeredRuleIds = new Set();

    triggered.forEach(r => {
      if (r && r.id) {
        triggeredRuleIds.add(r.id);
      }
    });

    if (triggeredRuleIds.size > 0) {
      scansWithFindingsCount++;
    }

    triggeredRuleIds.forEach(ruleId => {
      const stat = ruleStats.get(ruleId);
      if (stat) {
        stat.count++;
        if (scan.id && !stat.supportingScanIds.includes(scan.id)) {
          stat.supportingScanIds.push(scan.id);
        }
        // Capture evidence snippet
        const ruleObj = triggered.find(r => r.id === ruleId);
        if (ruleObj && ruleObj.evidence && Object.keys(ruleObj.evidence).length > 0) {
          stat.sampleEvidence.push({
            scanId: scan.id,
            evidence: ruleObj.evidence
          });
        }
      }

      // Categorize indicator using canonical rule identifier prefixes
      if (ruleId.startsWith('R1')) {
        categoryStats[INDICATOR_CATEGORIES.CREDENTIAL_TRICK].count++;
        categoryStats[INDICATOR_CATEGORIES.CREDENTIAL_TRICK].scanIds.push(scan.id);
      } else if (ruleId.startsWith('R2')) {
        categoryStats[INDICATOR_CATEGORIES.EXECUTION_VECTOR].count++;
        categoryStats[INDICATOR_CATEGORIES.EXECUTION_VECTOR].scanIds.push(scan.id);
      } else if (ruleId.startsWith('R3')) {
        categoryStats[INDICATOR_CATEGORIES.IP_AUTHENTICATION].count++;
        categoryStats[INDICATOR_CATEGORIES.IP_AUTHENTICATION].scanIds.push(scan.id);
      } else if (ruleId.startsWith('R4')) {
        categoryStats[INDICATOR_CATEGORIES.LOOKALIKE_HOMOGLYPH].count++;
        categoryStats[INDICATOR_CATEGORIES.LOOKALIKE_HOMOGLYPH].scanIds.push(scan.id);
      } else if (ruleId.startsWith('R5')) {
        categoryStats[INDICATOR_CATEGORIES.URL_SHORTENER].count++;
        categoryStats[INDICATOR_CATEGORIES.URL_SHORTENER].scanIds.push(scan.id);
      } else if (ruleId.startsWith('R6')) {
        categoryStats[INDICATOR_CATEGORIES.SUBDOMAIN_DECEPTION].count++;
        categoryStats[INDICATOR_CATEGORIES.SUBDOMAIN_DECEPTION].scanIds.push(scan.id);
      } else if (ruleId.startsWith('R7')) {
        categoryStats[INDICATOR_CATEGORIES.INSECURE_TRANSPORT].count++;
        categoryStats[INDICATOR_CATEGORIES.INSECURE_TRANSPORT].scanIds.push(scan.id);
      }
    });
  });

  // Sort rules by frequency descending
  const sortedRules = Array.from(ruleStats.values()).sort((a, b) => b.count - a.count);

  // Filter top active rules (triggered at least once)
  const activeRules = sortedRules.filter(r => r.count > 0);

  // Sort indicator categories by count descending
  const indicatorRanking = Object.values(categoryStats).sort((a, b) => b.count - a.count);

  // Generate actionable, explainable insights strictly grounded in observed evidence
  const insights = [];

  activeRules.forEach(ruleStat => {
    const pct = uniqueScanCount > 0 ? Math.round((ruleStat.count / uniqueScanCount) * 100) : 0;
    let defensiveAction = 'Maintain awareness of this threat pattern.';

    if (ruleStat.id === 'R1_USER_INFO_TRICK') {
      defensiveAction = 'Audit domain authority; train users to check destination host after the "@" sign.';
    } else if (ruleStat.id === 'R2_DANGEROUS_SCHEME') {
      defensiveAction = 'Block untrusted URI execution; never allow opening javascript: or data: schemes in browsers or webviews.';
    } else if (ruleStat.id === 'R3_IP_ADDRESS_LITERAL') {
      defensiveAction = 'Require authenticated corporate endpoints to use TLS certificates on verifiable domain names.';
    } else if (ruleStat.id === 'R4_PUNYCODE_TYPOSQUAT') {
      defensiveAction = 'Configure email/browser IDN homograph warnings to flag mixed-script Punycode impersonations.';
    } else if (ruleStat.id === 'R5_URL_SHORTENER') {
      defensiveAction = 'Require inspection of original destination; avoid clicking blind redirection tokens.';
    } else if (ruleStat.id === 'R6_DECEPTIVE_SUBDOMAIN') {
      defensiveAction = 'Verify true registrable root domain (the final two labels) before entering authentication tokens.';
    } else if (ruleStat.id === 'R7_INSECURE_HTTP') {
      defensiveAction = 'Enforce HTTPS Strict Transport Security (HSTS) and refuse credentials over unencrypted HTTP.';
    }

    insights.push({
      ruleId: ruleStat.id,
      title: `${ruleStat.name} Observed`,
      importance: ruleStat.severity.includes('SUSPICIOUS') ? 'HIGH' : 'MEDIUM',
      affectedCount: ruleStat.count,
      affectedPercentage: pct,
      explanation: `${ruleStat.id} appeared in ${ruleStat.count} of ${uniqueScanCount} analyzed scan(s) (${pct}%). ${ruleStat.category} indicator detected.`,
      supportingScanIds: ruleStat.supportingScanIds,
      defensiveAction
    });
  });

  // Local pattern summary statement
  let patternSummary = 'No heuristic threat indicators observed in local session history.';
  if (uniqueScanCount === 0) {
    patternSummary = 'No scan history recorded in this session. Execute link or QR scans to populate local threat intelligence.';
  } else if (activeRules.length > 0) {
    const topRule = activeRules[0];
    patternSummary = `In this session of ${uniqueScanCount} scan(s), ${scansWithFindingsCount} had heuristic findings. The most frequently observed heuristic was ${topRule.id} (${topRule.name}), appearing in ${topRule.count} scan(s).`;
  } else {
    patternSummary = `All ${uniqueScanCount} scanned payload(s) conformed to clean standard structure with 0 rule triggers.`;
  }

  return {
    sampleSize: uniqueScanCount,
    totalScans,
    uniqueScans: uniqueScanCount,
    scansWithFindings: scansWithFindingsCount,
    cleanScans: uniqueScanCount - scansWithFindingsCount,
    timeRange: timeRangeLabel,
    ruleFrequencies: sortedRules,
    activeRules,
    indicatorRanking,
    insights,
    patternSummary,
    disclaimer: 'This analysis reflects only heuristic observations from local in-memory session records. It does not represent live global threat feeds, confirmed malware classifications, or zero-day detection.'
  };
}
