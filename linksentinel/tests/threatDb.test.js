/**
 * threatDb.test.js - Unit and Regression Test Suite for Local Threat Intelligence Engine
 * for NOVA SPIRE — LinkSentinel
 */

import { threatDb, MATCH_TYPES, normalizeUrlForThreatLookup } from '../js/threatDatabase.js';
import { analyzeLink, VERDICTS } from '../js/verdictEngine.js';
import { createScanReport } from '../js/scanReport.js';

export function runThreatDbTests() {
  const results = [];

  function assert(name, condition, message = '') {
    results.push({
      suite: 'Threat Database Engine Tests',
      name,
      passed: Boolean(condition),
      message: condition ? 'Passed' : message
    });
  }

  // 1. Exact Phishing URL Match
  const phishUrl = 'https://paypal.secure-login-verification.example/auth';
  const phishLookup = threatDb.lookup(phishUrl);
  assert(
    'Exact phishing URL matches database record with EXACT_URL policy',
    phishLookup.matched === true &&
    phishLookup.matchType === MATCH_TYPES.EXACT_URL &&
    phishLookup.record.id === 'PT-8891042' &&
    phishLookup.record.targetBrand === 'PayPal',
    `Expected exact match on PT-8891042, got ${JSON.stringify(phishLookup)}`
  );

  // 2. Exact Malware URL Match
  const malwareUrl = 'http://198.51.100.45/payload/dropper.bin';
  const malwareLookup = threatDb.lookup(malwareUrl);
  assert(
    'Exact malware binary URL matches URLhaus record',
    malwareLookup.matched === true &&
    malwareLookup.record.id === 'UH-3498112' &&
    malwareLookup.record.category === 'malware',
    `Expected malware match UH-3498112, got ${JSON.stringify(malwareLookup)}`
  );

  // 3. Priority Override on Clean-Heuristic URL (SYN-001)
  const syn001Url = 'https://clean-structure-known-phish.example/login';
  const syn001Analysis = analyzeLink(syn001Url);
  const syn001Report = createScanReport(syn001Analysis);

  assert(
    'Confirmed threat match elevates clean-heuristic link to SUSPICIOUS',
    syn001Analysis.verdict === VERDICTS.SUSPICIOUS &&
    syn001Analysis.threatOverrideApplied === true &&
    syn001Report.calculatedScore >= 85 &&
    syn001Report.threatIntelligence.matched === true,
    `Expected SUSPICIOUS verdict with score >= 85, got verdict ${syn001Analysis.verdict} score ${syn001Report.calculatedScore}`
  );

  // 4. Clean synthetic heuristic score is preserved in report model
  assert(
    'Original heuristic score is preserved in report model when override applied',
    syn001Report.heuristicScore === 0 &&
    syn001Report.calculatedScore >= 85,
    `Expected heuristicScore=0 and calculatedScore>=85, got heuristicScore=${syn001Report.heuristicScore}, calculatedScore=${syn001Report.calculatedScore}`
  );

  // 5. Lookalike / Subdomain Match Prevention (Security critical: no unsafe substring matching)
  const attackerLookalike = 'https://paypal.com.attacker.example/login';
  const lookalikeLookup = threatDb.lookup(attackerLookalike);
  assert(
    'Lookalike subdomain string is NEVER matched against parent brand host',
    lookalikeLookup.matched === false &&
    lookalikeLookup.matchType === MATCH_TYPES.NONE,
    `Expected no match for ${attackerLookalike}, but matched: ${JSON.stringify(lookalikeLookup)}`
  );

  // 6. Host Policy Match (SYN-002 designated host policy)
  const hostMatchUrl = 'https://known-malicious-host.example/any/nested/path?param=val';
  const hostLookup = threatDb.lookup(hostMatchUrl);
  assert(
    'Designated EXACT_HOST record matches any path on malicious apex host',
    hostLookup.matched === true &&
    hostLookup.matchType === MATCH_TYPES.EXACT_HOST &&
    hostLookup.record.id === 'SYN-002',
    `Expected host match on SYN-002, got ${JSON.stringify(hostLookup)}`
  );

  // 7. Non-existent benign URL returns cleanly
  const benignUrl = 'https://clean-safe-domain.example/info';
  const benignLookup = threatDb.lookup(benignUrl);
  assert(
    'Unlisted benign URL returns matched: false with MATCH_TYPES.NONE',
    benignLookup.matched === false &&
    benignLookup.matchType === MATCH_TYPES.NONE,
    `Expected false, got ${JSON.stringify(benignLookup)}`
  );

  // 8. Normalization safety handles trailing slash and case invariance
  const normA = normalizeUrlForThreatLookup('HTTP://PORTAL.EXAMPLE:80/path/');
  const normB = normalizeUrlForThreatLookup('http://portal.example/path');
  assert(
    'URL normalization removes default port and standardizes trailing slash',
    normA.normalizedUrl === normB.normalizedUrl &&
    normA.normalizedHost === 'portal.example',
    `Expected normalized match, got A: ${normA.normalizedUrl}, B: ${normB.normalizedUrl}`
  );

  // 9. Atomic Update and Rollback Verification
  const initialStats = threatDb.getStatistics();
  const initialCount = initialStats.totalRecords;

  const testBatch = [
    ...threatDb.records,
    {
      id: 'TEST-TMP-01',
      url: 'https://transient-threat.example/drop',
      host: 'transient-threat.example',
      category: 'malware',
      source: 'Temporary Test Batch',
      verified: true,
      matchPolicy: 'EXACT_URL'
    }
  ];

  threatDb.loadDataset(testBatch, { version: 'test-delta-01' });
  const updatedStats = threatDb.getStatistics();
  assert(
    'Loading delta dataset increments record count atomically',
    updatedStats.totalRecords === initialCount + 1 &&
    updatedStats.canRollback === true,
    `Expected ${initialCount + 1} records, got ${updatedStats.totalRecords}`
  );

  // 10. Multi-Source Provenance Deduplication
  const multiSourceUrl = 'https://openphish.example.com/multi-source-test';
  const multiBatch = [
    ...threatDb.records,
    {
      id: 'OP-TEST-01',
      url: multiSourceUrl,
      host: 'openphish.example.com',
      category: 'phishing',
      source: 'OpenPhish Community Feed',
      feedEndpoint: 'https://openphish.com/feed.txt',
      indicator: multiSourceUrl,
      indicatorType: 'EXACT_URL',
      verified: true
    },
    {
      id: 'PT-TEST-02',
      url: multiSourceUrl,
      host: 'openphish.example.com',
      category: 'phishing',
      source: 'PhishTank Community Feed',
      feedEndpoint: 'https://phishtank.net/developer_info.php',
      indicator: multiSourceUrl,
      indicatorType: 'EXACT_URL',
      verified: true
    }
  ];
  threatDb.loadDataset(multiBatch, { source: 'Multi-Source Test' });
  const multiLookup = threatDb.lookup(multiSourceUrl);
  assert(
    'Multi-source match returns all corroborating feed records with deduplicated metadata',
    multiLookup.matched === true &&
    multiLookup.records.length === 2 &&
    multiLookup.records.some(r => r.source === 'OpenPhish Community Feed') &&
    multiLookup.records.some(r => r.source === 'PhishTank Community Feed'),
    `Expected 2 sources, got ${multiLookup.records?.length}`
  );
  threatDb.rollback();

  // 11. Stale Dataset Status Validation
  threatDb.setStale(true);
  const staleLookup = threatDb.lookup('https://clean-domain-stale-check.example/path');
  assert(
    'Stale threat dataset flags lookup with CHECK_INCOMPLETE_STALE without falsely marking safe',
    staleLookup.matched === false &&
    staleLookup.isStale === true &&
    staleLookup.matchType === MATCH_TYPES.CHECK_INCOMPLETE_STALE &&
    Boolean(staleLookup.stalenessWarning),
    `Expected CHECK_INCOMPLETE_STALE, got ${JSON.stringify(staleLookup)}`
  );
  threatDb.setStale(false);

  // 12. Threat Intelligence Match in Redirect Chain
  const redirectAnalysisMock = {
    mode: 'CONTROLLED_INSPECTION',
    verdict: 'THREAT_MATCH_IN_CHAIN',
    verdictText: 'Threat Intelligence Match in Redirect Chain',
    threatMatchingHop: 2,
    threatMatch: {
      matched: true,
      matchType: MATCH_TYPES.EXACT_URL,
      record: {
        id: 'UH-3498112',
        source: 'URLhaus Abuse.ch Feed',
        category: 'malware',
        indicator: 'http://198.51.100.45/payload/dropper.bin',
        targetBrand: 'URLhaus Dropper',
        verified: true
      }
    },
    redirectCount: 1,
    reason: 'Hop #2 matched URLhaus Abuse.ch Feed as confirmed MALWARE.'
  };

  const redirectLinkScan = analyzeLink('https://benign-looking-shortener.example/click', {
    redirectResult: redirectAnalysisMock
  });
  const redirectReport = createScanReport(redirectLinkScan);

  assert(
    'Threat match on redirect hop elevates overall verdict to SUSPICIOUS with minimum score 85',
    redirectLinkScan.verdict === VERDICTS.SUSPICIOUS &&
    redirectReport.calculatedScore >= 85 &&
    redirectReport.threatIntelligence.matched === true &&
    redirectReport.threatIntelligence.isRedirectHopMatch === true &&
    redirectReport.threatIntelligence.matchedHopIndex === 2,
    `Expected redirect hop match on hop #2 with score >= 85, got ${redirectReport.calculatedScore}`
  );

  return results;
}
