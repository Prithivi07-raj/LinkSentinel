/**
 * comparisonEngine.js - Advanced Scan Comparison Engine
 * for NOVA SPIRE — LinkSentinel
 * 
 * Provides deterministic side-by-side analysis, rule-by-rule matching,
 * risk difference scoring, and evidence-grounded summary generation.
 * 100% offline, zero network telemetry, zero mock data.
 */

import { RULE_CATALOG } from './ruleCatalog.js';

/**
 * Compares two scan records from Scan History.
 * @param {Object} scanA - First scan record
 * @param {Object} scanB - Second scan record
 * @returns {Object} Comprehensive comparison model
 */
export function compareScans(scanA, scanB) {
  if (!scanA || !scanB) {
    return {
      isValid: false,
      error: 'Two valid scan records are required for comparison.'
    };
  }

  if (scanA.id && scanB.id && scanA.id === scanB.id) {
    return {
      isValid: false,
      error: 'Cannot compare a scan record against itself. Please select two distinct scans.'
    };
  }

  // Helper to extract a normalized numeric risk score
  const extractScore = (scan) => {
    if (typeof scan.calculatedScore === 'number' && !isNaN(scan.calculatedScore)) {
      return scan.calculatedScore;
    }
    if (typeof scan.score === 'number' && !isNaN(scan.score)) {
      return scan.score;
    }
    if (typeof scan.riskScore === 'number' && !isNaN(scan.riskScore)) {
      return scan.riskScore;
    }
    if (scan.calculatedScore !== null && scan.calculatedScore !== undefined && !isNaN(Number(scan.calculatedScore))) {
      return Number(scan.calculatedScore);
    }
    if (scan.score !== null && scan.score !== undefined && !isNaN(Number(scan.score))) {
      return Number(scan.score);
    }
    return null;
  };

  // 1. Meta Comparison
  const meta = {
    scanA: {
      id: scanA.id || 'SCAN-A',
      timestamp: scanA.timestamp || 'Unknown',
      source: scanA.source || 'Direct Input',
      isQr: Boolean(scanA.isQr || (scanA.source && scanA.source.includes('QR'))),
      input: scanA.originalInput || scanA.input || '',
      decodedPayload: scanA.decodedPayload || null,
      classification: scanA.payloadClassification || 'Unclassified',
      verdict: scanA.verdict || 'UNKNOWN',
      severity: scanA.severityLevel || 'LOW',
      score: extractScore(scanA)
    },
    scanB: {
      id: scanB.id || 'SCAN-B',
      timestamp: scanB.timestamp || 'Unknown',
      source: scanB.source || 'Direct Input',
      isQr: Boolean(scanB.isQr || (scanB.source && scanB.source.includes('QR'))),
      input: scanB.originalInput || scanB.input || '',
      decodedPayload: scanB.decodedPayload || null,
      classification: scanB.payloadClassification || 'Unclassified',
      verdict: scanB.verdict || 'UNKNOWN',
      severity: scanB.severityLevel || 'LOW',
      score: extractScore(scanB)
    }
  };

  // 2. Risk Score Difference Analysis
  const hasScores = meta.scanA.score !== null && meta.scanB.score !== null;
  let riskDifference = null;

  if (hasScores) {
    const diff = meta.scanB.score - meta.scanA.score;
    const absDiff = Math.abs(diff);
    let comparisonStatement = '';

    if (diff > 0) {
      comparisonStatement = `Scan B exhibits a higher assessed heuristic risk score (+${absDiff} pts) than Scan A.`;
    } else if (diff < 0) {
      comparisonStatement = `Scan A exhibits a higher assessed heuristic risk score (+${absDiff} pts) than Scan B.`;
    } else {
      comparisonStatement = `Both scans share identical assessed heuristic risk scores (${meta.scanA.score}/100).`;
    }

    riskDifference = {
      available: true,
      scoreA: meta.scanA.score,
      scoreB: meta.scanB.score,
      absoluteDifference: absDiff,
      delta: diff,
      higherRiskScan: diff > 0 ? 'B' : (diff < 0 ? 'A' : 'TIED'),
      statement: comparisonStatement
    };
  } else {
    riskDifference = {
      available: false,
      scoreA: meta.scanA.score,
      scoreB: meta.scanB.score,
      absoluteDifference: null,
      delta: null,
      higherRiskScan: null,
      statement: 'Reliable numerical risk score comparison unavailable because one or both scans lack comparable score fields.'
    };
  }

  // 3. Structural Field Comparison (URL Anatomy or Payload Attributes)
  const anatomyA = scanA.anatomy || null;
  const anatomyB = scanB.anatomy || null;

  const compareField = (name, valA, valB) => {
    const hasA = valA !== null && valA !== undefined && valA !== '';
    const hasB = valB !== null && valB !== undefined && valB !== '';
    let status = 'identical';

    if (!hasA && !hasB) status = 'unavailable';
    else if (hasA && !hasB) status = 'only_a';
    else if (!hasA && hasB) status = 'only_b';
    else if (String(valA) !== String(valB)) status = 'different';
    else status = 'both';

    return {
      field: name,
      valA: hasA ? valA : null,
      valB: hasB ? valB : null,
      status // 'both' (identical), 'different', 'only_a', 'only_b', 'unavailable'
    };
  };

  const structuralFields = [
    compareField('Payload Classification', meta.scanA.classification, meta.scanB.classification),
    compareField('Scheme / Protocol', anatomyA?.scheme, anatomyB?.scheme),
    compareField('Host / Authority', anatomyA?.hostname, anatomyB?.hostname),
    compareField('User-Info / Credentials', anatomyA?.userInfo, anatomyB?.userInfo),
    compareField('Port', anatomyA?.port, anatomyB?.port),
    compareField('Pathname', anatomyA?.pathname, anatomyB?.pathname),
    compareField('Query Parameters', anatomyA?.search, anatomyB?.search),
    compareField('Hash Fragment', anatomyA?.hash, anatomyB?.hash),
    compareField('Numeric IP Literal', anatomyA?.isIpLiteral ? `Yes (${anatomyA.ipVersion})` : (anatomyA ? 'No' : null), anatomyB?.isIpLiteral ? `Yes (${anatomyB.ipVersion})` : (anatomyB ? 'No' : null)),
    compareField('Overall Verdict', meta.scanA.verdict, meta.scanB.verdict),
    compareField('Assessed Severity', meta.scanA.severity, meta.scanB.severity)
  ];

  // 4. Rule-by-Rule Comparison (Matched by Stable Rule ID)
  // Use canonical catalog IDs (R1-R7)
  const catalogRuleIds = RULE_CATALOG.map(r => r.id);

  const triggeredSetA = new Set((scanA.triggeredRules || []).map(r => r.id));
  const triggeredSetB = new Set((scanB.triggeredRules || []).map(r => r.id));

  const rulesMapA = new Map();
  (scanA.allRules || scanA.triggeredRules || []).forEach(r => rulesMapA.set(r.id, r));

  const rulesMapB = new Map();
  (scanB.allRules || scanB.triggeredRules || []).forEach(r => rulesMapB.set(r.id, r));

  const ruleComparisons = catalogRuleIds.map(ruleId => {
    const catalogEntry = RULE_CATALOG.find(r => r.id === ruleId);
    const ruleA = rulesMapA.get(ruleId);
    const ruleB = rulesMapB.get(ruleId);

    const triggeredA = triggeredSetA.has(ruleId) || Boolean(ruleA?.triggered);
    const triggeredB = triggeredSetB.has(ruleId) || Boolean(ruleB?.triggered);

    let status = 'both_clean';
    if (triggeredA && triggeredB) status = 'both_triggered';
    else if (triggeredA && !triggeredB) status = 'only_a_triggered';
    else if (!triggeredA && triggeredB) status = 'only_b_triggered';

    const evidenceA = ruleA?.evidence && Object.keys(ruleA.evidence).length > 0 ? ruleA.evidence : null;
    const evidenceB = ruleB?.evidence && Object.keys(ruleB.evidence).length > 0 ? ruleB.evidence : null;

    return {
      id: ruleId,
      name: catalogEntry ? catalogEntry.name : (ruleA?.name || ruleB?.name || ruleId),
      category: catalogEntry?.category || 'General',
      triggeredA,
      triggeredB,
      status, // 'both_clean', 'both_triggered', 'only_a_triggered', 'only_b_triggered'
      severityA: ruleA?.severity || (catalogEntry ? catalogEntry.severity : 'NONE'),
      severityB: ruleB?.severity || (catalogEntry ? catalogEntry.severity : 'NONE'),
      explanationA: ruleA?.explanation || (catalogEntry ? catalogEntry.whyRisky : ''),
      explanationB: ruleB?.explanation || (catalogEntry ? catalogEntry.whyRisky : ''),
      evidenceA,
      evidenceB
    };
  });

  // Extract exclusive triggers
  const onlyATriggers = ruleComparisons.filter(r => r.status === 'only_a_triggered');
  const onlyBTriggers = ruleComparisons.filter(r => r.status === 'only_b_triggered');
  const bothTriggers = ruleComparisons.filter(r => r.status === 'both_triggered');

  // 5. Evidence-Grounded Summary Formulation
  const summaryPoints = [];

  if (riskDifference.available && riskDifference.higherRiskScan !== 'TIED') {
    summaryPoints.push(riskDifference.statement);
  } else if (meta.scanA.verdict !== meta.scanB.verdict) {
    summaryPoints.push(`Verdict divergence: Scan A was evaluated as "${meta.scanA.verdict}", whereas Scan B was evaluated as "${meta.scanB.verdict}".`);
  } else {
    summaryPoints.push(`Both scans yielded the same overall verdict category: "${meta.scanA.verdict}".`);
  }

  if (onlyBTriggers.length > 0) {
    const ruleNames = onlyBTriggers.map(r => `[${r.id}] ${r.name}`).join(', ');
    summaryPoints.push(`Scan B triggered heuristic indicator(s) not observed in Scan A: ${ruleNames}.`);
  }

  if (onlyATriggers.length > 0) {
    const ruleNames = onlyATriggers.map(r => `[${r.id}] ${r.name}`).join(', ');
    summaryPoints.push(`Scan A triggered heuristic indicator(s) not observed in Scan B: ${ruleNames}.`);
  }

  if (bothTriggers.length > 0) {
    const ruleNames = bothTriggers.map(r => `[${r.id}]`).join(', ');
    summaryPoints.push(`Both scans shared triggered heuristic(s): ${ruleNames}.`);
  }

  if (onlyATriggers.length === 0 && onlyBTriggers.length === 0 && bothTriggers.length === 0) {
    summaryPoints.push('Neither scan triggered any heuristic security indicators.');
  }

  // Anatomy differences
  if (anatomyA && anatomyB) {
    if (anatomyA.hostname !== anatomyB.hostname) {
      summaryPoints.push(`Target destinations differ: Scan A points to "${anatomyA.hostname || 'N/A'}" while Scan B points to "${anatomyB.hostname || 'N/A'}".`);
    }
  } else if (anatomyA && !anatomyB) {
    summaryPoints.push('Scan A is a structured web URL, whereas Scan B is an inert plain-text or non-URL payload.');
  } else if (!anatomyA && anatomyB) {
    summaryPoints.push('Scan A is an inert plain-text or non-URL payload, whereas Scan B is a structured web URL.');
  }

  return {
    isValid: true,
    comparisonId: `CMP-${Date.now().toString(36).toUpperCase()}`,
    timestamp: new Date().toISOString(),
    meta,
    riskDifference,
    structuralFields,
    ruleComparisons,
    exclusiveCounts: {
      onlyA: onlyATriggers.length,
      onlyB: onlyBTriggers.length,
      shared: bothTriggers.length
    },
    summary: summaryPoints.join(' ')
  };
}
