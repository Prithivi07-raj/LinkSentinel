import {
  analyzeStaticRedirectPatterns,
  analyzeSuppliedRedirectTrace,
  inspectControlledRedirectChain,
  isProhibitedHostOrIp,
  resolveRedirectLocation,
  REDIRECT_STATUS,
  REDIRECT_VERDICTS
} from '../js/redirectAnalysis.js';

export async function runRedirectTests() {
  const results = [];

  function assert(name, condition, message = '') {
    results.push({
      suite: 'Controlled Redirect Analysis Tests',
      name,
      passed: Boolean(condition),
      message: condition ? 'Passed' : message
    });
  }

  // 1. Static Parameter Detection (Mode A)
  const staticUrl = 'https://auth.company.example/login?redirect_uri=https%3A%2F%2Fapp.partner.example%2Fcallback&scope=read';
  const staticRes = analyzeStaticRedirectPatterns(staticUrl);
  assert(
    'Static analysis identifies known redirect query parameter (redirect_uri)',
    staticRes.hasRedirectIndicators === true &&
    staticRes.detectedParameters.length === 1 &&
    staticRes.detectedParameters[0].param === 'redirect_uri' &&
    staticRes.detectedParameters[0].target === 'https://app.partner.example/callback' &&
    staticRes.detectedParameters[0].isEmbeddedUrl === true &&
    staticRes.chainVerified === false,
    `Expected redirect_uri match, got ${JSON.stringify(staticRes)}`
  );

  // 2. Benign URL without redirect parameters
  const cleanUrl = 'https://docs.developer.example/api/v2/endpoints?page=2&limit=50';
  const cleanRes = analyzeStaticRedirectPatterns(cleanUrl);
  assert(
    'Benign parameters (page, limit) are not flagged as redirect vectors',
    cleanRes.hasRedirectIndicators === false &&
    cleanRes.detectedParameters.length === 0,
    `Expected no redirect indicators, got ${JSON.stringify(cleanRes)}`
  );

  // 3. Supplied Trace Math: N nodes produce exactly N-1 transitions
  const nodes4 = [
    'https://origin.example/click',
    'https://tracker.example/hop1',
    'https://partner.example/hop2',
    'https://destination.example/final'
  ];
  const trace4Res = analyzeSuppliedRedirectTrace(nodes4);
  assert(
    'Supplied trace with 4 nodes produces exactly 3 transitions',
    trace4Res.totalNodes === 4 &&
    trace4Res.totalTransitions === 3 &&
    trace4Res.transitions.length === 3,
    `Expected 3 transitions for 4 nodes, got ${trace4Res.totalTransitions}`
  );

  // 4. Supplied Trace: Single URL produces 0 transitions
  const nodes1 = ['https://single.example/landing'];
  const trace1Res = analyzeSuppliedRedirectTrace(nodes1);
  assert(
    'Trace with 1 node produces 0 transitions without error',
    trace1Res.totalNodes === 1 &&
    trace1Res.totalTransitions === 0 &&
    trace1Res.transitions.length === 0,
    `Expected 0 transitions, got ${trace1Res.totalTransitions}`
  );

  // 5. Hostname Boundary Shift Detection
  assert(
    'Cross-domain hops are correctly identified between different authorities',
    trace4Res.crossDomainTransitions === 3 &&
    trace4Res.transitions[0].isCrossDomain === true &&
    trace4Res.transitions[0].fromHost === 'origin.example' &&
    trace4Res.transitions[0].toHost === 'tracker.example',
    `Expected cross-domain transitions, got ${JSON.stringify(trace4Res.transitions[0])}`
  );

  // 6. Suspicious IP literal transition detection in redirect trace
  const ipHopTrace = [
    'https://safe-domain.example/ad/out',
    'http://198.51.100.45/malware/drop'
  ];
  const ipHopRes = analyzeSuppliedRedirectTrace(ipHopTrace);
  assert(
    'Transition landing on raw numeric IP literal is flagged as suspicious',
    ipHopRes.riskDetected === true &&
    ipHopRes.suspiciousTransitions === 1 &&
    ipHopRes.transitions[0].isSuspicious === true &&
    ipHopRes.verdict === REDIRECT_VERDICTS.SUSPICIOUS,
    `Expected suspicious IP transition, got ${JSON.stringify(ipHopRes)}`
  );

  // 7. Controlled Mode 2 Inspection: Single Benign Hop
  const mockSingleHopFetcher = async (url) => {
    if (url === 'https://short.example/link') {
      return {
        status: 301,
        headers: { get: () => 'https://destination.example/welcome' }
      };
    }
    return {
      status: 200,
      headers: { get: () => null }
    };
  };

  const singleHopRes = await inspectControlledRedirectChain('https://short.example/link', {
    fetcher: mockSingleHopFetcher
  });

  assert(
    'Controlled inspection evaluates 1 benign redirect hop correctly',
    singleHopRes.isCompleted === true &&
    singleHopRes.redirectCount === 1 &&
    singleHopRes.verdict === REDIRECT_VERDICTS.BENIGN &&
    singleHopRes.finalUrl === 'https://destination.example/welcome',
    `Expected 1 benign redirect, got ${JSON.stringify(singleHopRes)}`
  );

  // 8. Controlled Mode 2 Inspection: 3 Redirects Triggers MULTI_REDIRECT_REVIEW
  const mockThreeHopFetcher = async (url) => {
    if (url === 'https://origin.example/start') {
      return { status: 302, headers: { get: () => 'https://hop1.example/step1' } };
    }
    if (url === 'https://hop1.example/step1') {
      return { status: 302, headers: { get: () => 'https://hop2.example/step2' } };
    }
    if (url === 'https://hop2.example/step2') {
      return { status: 302, headers: { get: () => 'https://final.example/landing' } };
    }
    return { status: 200, headers: { get: () => null } };
  };

  const threeHopRes = await inspectControlledRedirectChain('https://origin.example/start', {
    fetcher: mockThreeHopFetcher,
    reviewThreshold: 3
  });

  assert(
    'Chain with 3 redirects triggers MULTI_REDIRECT_REVIEW threshold',
    threeHopRes.redirectCount === 3 &&
    threeHopRes.verdict === REDIRECT_VERDICTS.REVIEW,
    `Expected MULTI_REDIRECT_REVIEW, got ${threeHopRes.verdict} count ${threeHopRes.redirectCount}`
  );

  // 9. Relative Location Header Resolution
  const mockRelativeFetcher = async (url) => {
    if (url === 'https://portal.example/sub/login') {
      return { status: 302, headers: { get: () => '/auth/callback' } };
    }
    return { status: 200, headers: { get: () => null } };
  };

  const relativeRes = await inspectControlledRedirectChain('https://portal.example/sub/login', {
    fetcher: mockRelativeFetcher
  });

  assert(
    'Relative Location header path (/auth/callback) resolves to absolute destination',
    relativeRes.isCompleted === true &&
    relativeRes.finalUrl === 'https://portal.example/auth/callback',
    `Expected https://portal.example/auth/callback, got ${relativeRes.finalUrl}`
  );

  // 10. Loop Detection Stops Chain
  const mockLoopFetcher = async (url) => {
    if (url === 'https://loop.example/a') {
      return { status: 302, headers: { get: () => 'https://loop.example/b' } };
    }
    if (url === 'https://loop.example/b') {
      return { status: 302, headers: { get: () => 'https://loop.example/a' } };
    }
    return { status: 200, headers: { get: () => null } };
  };

  const loopRes = await inspectControlledRedirectChain('https://loop.example/a', {
    fetcher: mockLoopFetcher
  });

  assert(
    'Redirect loop is safely detected and terminated with REDIRECT_INSPECTION_INCOMPLETE',
    loopRes.inspectionStatus === REDIRECT_STATUS.LOOP_DETECTED &&
    loopRes.verdict === REDIRECT_VERDICTS.INCOMPLETE,
    `Expected LOOP_DETECTED, got ${loopRes.inspectionStatus} verdict ${loopRes.verdict}`
  );

  // 11. Timeout Handling Marks Inspection Incomplete (Never Safe)
  const mockTimeoutFetcher = async () => {
    throw new Error('TIMEOUT');
  };

  const timeoutRes = await inspectControlledRedirectChain('https://slow-server.example/hang', {
    fetcher: mockTimeoutFetcher
  });

  assert(
    'Network timeout stops execution and verdict is marked REDIRECT_INSPECTION_INCOMPLETE',
    timeoutRes.inspectionStatus === REDIRECT_STATUS.NETWORK_TIMEOUT &&
    timeoutRes.verdict === REDIRECT_VERDICTS.INCOMPLETE,
    `Expected NETWORK_TIMEOUT and INCOMPLETE, got ${timeoutRes.inspectionStatus}`
  );

  // 12. SSRF Protection: Private IP and Cloud Metadata (169.254.169.254) Blocked
  assert(
    'Private IP addresses and cloud metadata endpoint (169.254.169.254) are prohibited',
    isProhibitedHostOrIp('127.0.0.1') === true &&
    isProhibitedHostOrIp('10.0.0.1') === true &&
    isProhibitedHostOrIp('172.16.5.4') === true &&
    isProhibitedHostOrIp('192.168.1.1') === true &&
    isProhibitedHostOrIp('169.254.169.254') === true &&
    isProhibitedHostOrIp('localhost') === true &&
    isProhibitedHostOrIp('public-site.example') === false,
    'SSRF address filter failed'
  );

  const mockSsrfFetcher = async (url) => {
    return { status: 302, headers: { get: () => 'http://169.254.169.254/latest/meta-data/' } };
  };

  const ssrfRes = await inspectControlledRedirectChain('https://redirect-to-metadata.example/probe', {
    fetcher: mockSsrfFetcher
  });

  assert(
    'Controlled inspection actively aborts when redirect targets cloud metadata or private IP',
    ssrfRes.inspectionStatus === REDIRECT_STATUS.BLOCKED_DESTINATION &&
    ssrfRes.verdict === REDIRECT_VERDICTS.INCOMPLETE,
    `Expected BLOCKED_DESTINATION, got ${ssrfRes.inspectionStatus}`
  );

  return results;
}
