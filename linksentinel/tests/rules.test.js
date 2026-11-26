/**
 * rules.test.js - Unit tests for ruleEngine.js and verdictEngine.js
 */

import { analyzeLink } from '../js/verdictEngine.js';
import { FIXTURES } from './fixtures.js';

export function runRuleTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'Rule & Verdict Engine',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // 1. Benign fixtures test
  for (const item of FIXTURES.BENIGN) {
    const analysis = analyzeLink(item.url);
    assert(
      `Benign: ${item.name}`,
      analysis.verdict === item.expectedVerdict && analysis.triggeredCount === item.expectedTriggerCount,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 2. R1 fixtures test
  for (const item of FIXTURES.R1_USER_INFO) {
    const analysis = analyzeLink(item.url);
    const hasR1 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R1: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR1,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 3. R2 fixtures test
  for (const item of FIXTURES.R2_DANGEROUS_SCHEMES) {
    const analysis = analyzeLink(item.url);
    const hasR2 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R2: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR2,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 4. R3 fixtures test
  for (const item of FIXTURES.R3_IP_WITH_LOGIN) {
    const analysis = analyzeLink(item.url);
    const hasR3 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R3: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR3,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 5. R4 fixtures test
  for (const item of FIXTURES.R4_PUNYCODE_LOOKALIKE) {
    const analysis = analyzeLink(item.url);
    const hasR4 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R4: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR4,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 6. R5 fixtures test
  for (const item of FIXTURES.R5_SHORTENERS) {
    const analysis = analyzeLink(item.url);
    const hasR5 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R5: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR5,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 7. R6 fixtures test
  for (const item of FIXTURES.R6_DECEPTIVE_HOSTNAME) {
    const analysis = analyzeLink(item.url);
    const hasR6 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R6: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR6,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 8. R7 fixtures test
  for (const item of FIXTURES.R7_HTTP_LOGIN) {
    const analysis = analyzeLink(item.url);
    const hasR7 = analysis.triggeredRules.some(r => r.id === item.expectedRule);
    assert(
      `R7: ${item.name}`,
      analysis.verdict === item.expectedVerdict && hasR7,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  // 9. Edge cases test
  for (const item of FIXTURES.EDGE_CASES) {
    const analysis = analyzeLink(item.url);
    const passed = analysis.verdict === item.expectedVerdict;
    assert(
      `Edge Case: ${item.name}`,
      passed,
      { url: item.url, verdict: analysis.verdict, triggered: analysis.triggeredRules.map(r => r.id) }
    );
  }

  return results;
}
