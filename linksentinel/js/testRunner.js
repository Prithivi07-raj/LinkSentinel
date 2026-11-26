/**
 * testRunner.js - Unified Test Runner for NOVA SPIRE — LinkSentinel
 * 
 * Works seamlessly in both:
 * 1. Node.js CLI environment (node js/testRunner.js)
 * 2. In-browser client test runner execution
 */

import { runParserTests } from '../tests/parser.test.js';
import { runRuleTests } from '../tests/rules.test.js';
import { runQrTests } from '../tests/qr.test.js';
import { runReportTests } from '../tests/report.test.js';
import { runAnalyticsTests } from '../tests/analytics.test.js';
import { runComparisonTests } from '../tests/comparison.test.js';
import { runIntelligenceTests } from '../tests/intelligence.test.js';
import { runThreatDbTests } from '../tests/threatDb.test.js';
import { runRedirectTests } from '../tests/redirect.test.js';

export async function runAllTests() {
  const parserResults = runParserTests();
  const ruleResults = runRuleTests();
  const qrResults = await runQrTests();
  const reportResults = runReportTests();
  const analyticsResults = runAnalyticsTests();
  const comparisonResults = runComparisonTests();
  const intelligenceResults = runIntelligenceTests();
  const threatDbResults = runThreatDbTests();
  const redirectResults = await runRedirectTests();
  const allResults = [
    ...parserResults,
    ...ruleResults,
    ...qrResults,
    ...reportResults,
    ...analyticsResults,
    ...comparisonResults,
    ...intelligenceResults,
    ...threatDbResults,
    ...redirectResults
  ];

  const total = allResults.length;
  const passed = allResults.filter(r => r.passed).length;
  const failed = total - passed;

  return {
    timestamp: new Date().toISOString(),
    total,
    passed,
    failed,
    results: allResults
  };
}

// If running directly under Node.js CLI
if (typeof process !== 'undefined' && process.argv && process.argv[1]?.includes('testRunner.js')) {
  console.log('====================================================');
  console.log('NOVA SPIRE — LinkSentinel Full Engine & QR Test Suite');
  console.log('====================================================\n');

  runAllTests().then(suite => {
    let currentSuite = '';
    for (const t of suite.results) {
      if (t.suite !== currentSuite) {
        currentSuite = t.suite;
        console.log(`\n--- [${currentSuite}] ---`);
      }
      const symbol = t.passed ? '✓ PASS' : '✗ FAIL';
      console.log(`${symbol} : ${t.name}`);
      if (!t.passed) {
        console.error('   Details:', JSON.stringify(t.details, null, 2));
      }
    }

    console.log('\n====================================================');
    console.log(`Test Execution Summary: ${suite.passed}/${suite.total} Passed (${suite.failed} Failed)`);
    console.log('====================================================');

    if (suite.failed > 0) {
      process.exit(1);
    } else {
      process.exit(0);
    }
  }).catch(err => {
    console.error('Test Runner Execution Fatal Error:', err);
    process.exit(1);
  });
}
