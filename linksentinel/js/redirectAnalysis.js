/**
 * redirectAnalysis.js - Controlled Static & Trace-Based Redirect Analysis
 * for NOVA SPIRE — LinkSentinel
 * 
 * Implements:
 * - Mode 1: Offline structural analysis (inspects query parameters without live network calls).
 *   Explicitly states that an actual redirect chain has not been verified.
 * - Mode 2: Controlled safe HTTP redirect inspection (bounded, safe against SSRF/private networks,
 *   loop detection, timeout, max hop limits, zero credential leakage).
 * - Connected threat intelligence lookup across all observed hops.
 * - Clear verdict rules:
 *   - No redirects observed
 *   - 1-2 redirects observed (benign)
 *   - Multiple redirects (>= configurable threshold, default 3) -> REVIEW
 *   - Suspicious redirect indicators in chain -> SUSPICIOUS - REVIEW REQUIRED
 *   - Redirect reaches confirmed threat intelligence -> THREAT MATCH IN REDIRECT CHAIN
 *   - Inspection blocked, failed, or unavailable -> REDIRECT INSPECTION INCOMPLETE (never labeled safe)
 */

import { parseUrl } from './urlParser.js';
import { threatDb } from './threatDatabase.js';

// Suspicious redirect parameter candidates commonly used in open redirects
export const KNOWN_REDIRECT_PARAM_NAMES = new Set([
  'redirect', 'redirect_to', 'redirect_uri', 'redirect_url',
  'next', 'url', 'target', 'dest', 'destination', 'return',
  'return_to', 'return_url', 'rurl', 'out', 'goto', 'link',
  'forward', 'relay', 'callback', 'continue', 'auth_redirect'
]);

// Configurable operational thresholds
export const DEFAULT_REDIRECT_CONFIG = {
  maxHops: 5,
  reviewThreshold: 3, // 3 or more redirects marks for review
  timeoutMs: 4000,
  allowNetworkInspection: false // default false for strict offline posture
};

export const REDIRECT_STATUS = {
  NOT_INSPECTED_OFFLINE: 'NOT_INSPECTED_OFFLINE',
  COMPLETED: 'COMPLETED',
  LOOP_DETECTED: 'LOOP_DETECTED',
  MAX_HOPS_EXCEEDED: 'MAX_HOPS_EXCEEDED',
  BLOCKED_DESTINATION: 'BLOCKED_DESTINATION',
  NETWORK_TIMEOUT: 'NETWORK_TIMEOUT',
  NETWORK_ERROR: 'NETWORK_ERROR',
  FAILED: 'FAILED'
};

export const REDIRECT_VERDICTS = {
  NONE: 'NO_REDIRECTS',
  BENIGN: 'BENIGN_REDIRECTS',
  REVIEW: 'MULTI_REDIRECT_REVIEW',
  SUSPICIOUS: 'SUSPICIOUS_REDIRECT_CHAIN',
  THREAT_MATCH: 'THREAT_MATCH_IN_CHAIN',
  INCOMPLETE: 'REDIRECT_INSPECTION_INCOMPLETE'
};

/**
 * Validates whether a destination hostname or IP is a prohibited private,
 * loopback, link-local, or cloud metadata address (defense against SSRF).
 * @param {string} host 
 * @returns {boolean} True if prohibited
 */
export function isProhibitedHostOrIp(host) {
  if (!host) return true;
  const lower = host.toLowerCase().trim();

  // Strip brackets from IPv6
  const cleanHost = lower.startsWith('[') && lower.endsWith(']')
    ? lower.slice(1, -1)
    : lower;

  // Localhost aliases
  if (cleanHost === 'localhost' || cleanHost.endsWith('.localhost') || cleanHost.endsWith('.local')) {
    return true;
  }

  // IPv4 Private & Reserved Ranges:
  // 127.0.0.0/8 (Loopback)
  // 10.0.0.0/8 (Private RFC 1918)
  // 172.16.0.0/12 (Private RFC 1918)
  // 192.168.0.0/16 (Private RFC 1918)
  // 169.254.0.0/16 (Link-local & Cloud Metadata: 169.254.169.254)
  // 0.0.0.0/8 (Current network)
  const ipv4Match = cleanHost.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1, 5).map(Number);
    if (octets.some(o => o < 0 || o > 255)) return true;

    // Loopback 127.x.x.x
    if (octets[0] === 127) return true;
    // 0.0.0.0/8
    if (octets[0] === 0) return true;
    // 10.0.0.0/8
    if (octets[0] === 10) return true;
    // 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
    // 192.168.0.0/16
    if (octets[0] === 192 && octets[1] === 168) return true;
    // 169.254.0.0/16 (includes 169.254.169.254)
    if (octets[0] === 169 && octets[1] === 254) return true;
    // Broadcast
    if (octets[0] === 255 && octets[1] === 255 && octets[2] === 255 && octets[3] === 255) return true;
  }

  // IPv6 Private / Loopback / Link-local
  if (cleanHost === '::1' || cleanHost === '::' || cleanHost.startsWith('fe80:') || cleanHost.startsWith('fc00:') || cleanHost.startsWith('fd00:')) {
    return true;
  }

  return false;
}

/**
 * Resolves a redirect location header against the current URL.
 * Handles absolute URLs as well as relative paths (e.g. '/login' or 'next-page').
 * @param {string} locationHeader 
 * @param {string} currentUrl 
 * @returns {string|null} Resolved absolute URL
 */
export function resolveRedirectLocation(locationHeader, currentUrl) {
  if (!locationHeader || typeof locationHeader !== 'string') return null;
  const trimmed = locationHeader.trim();
  try {
    return new URL(trimmed, currentUrl).href;
  } catch (e) {
    return null;
  }
}

/**
 * Mode 1: Offline Structural Redirect Analysis.
 * Inspects query parameters for embedded URLs or open-redirect indicators without live network calls.
 * Explicitly notes that live redirect chain has not been verified.
 * @param {string|Object} urlOrParsed 
 * @returns {Object} Static redirect findings
 */
export function analyzeStaticRedirectPatterns(urlOrParsed) {
  const parsed = typeof urlOrParsed === 'string' ? parseUrl(urlOrParsed) : urlOrParsed;

  if (!parsed || !parsed.isValid) {
    return {
      mode: 'OFFLINE_STRUCTURAL',
      hasRedirectIndicator: false,
      hasRedirectIndicators: false,
      potentialRedirects: [],
      detectedParameters: [],
      embeddedUrls: [],
      chainVerified: false,
      notes: 'Invalid or non-web target. Static redirect inspection not applicable.'
    };
  }

  const potentialRedirects = [];
  const embeddedUrls = [];
  const queryParams = parsed.queryParams || {};

  for (const [key, value] of Object.entries(queryParams)) {
    const lowerKey = key.toLowerCase();
    const strVal = String(value || '').trim();

    const isSuspectKey = KNOWN_REDIRECT_PARAM_NAMES.has(lowerKey);
    let isUrlValue = false;
    let decodedUrl = null;

    // Check if value looks like a URL or protocol-relative target
    if (/^(https?:|\/\/|\/)/i.test(strVal)) {
      isUrlValue = true;
      decodedUrl = strVal;
    } else {
      // Try URL-decoding once in case it was encoded
      try {
        const decoded = decodeURIComponent(strVal);
        if (/^(https?:|\/\/|\/)/i.test(decoded) && decoded !== strVal) {
          isUrlValue = true;
          decodedUrl = decoded;
        }
      } catch (e) {}
    }

    if (isSuspectKey || isUrlValue) {
      const entry = {
        paramName: key,
        rawParamValue: strVal,
        decodedTarget: decodedUrl || strVal,
        isSuspectParameterName: isSuspectKey,
        isTargetAUrl: isUrlValue
      };

      potentialRedirects.push(entry);
      if (isUrlValue && decodedUrl) {
        embeddedUrls.push(decodedUrl);
      }
    }
  }

  const hasIndicator = potentialRedirects.length > 0;

  return {
    mode: 'OFFLINE_STRUCTURAL',
    hasRedirectIndicator: hasIndicator,
    hasRedirectIndicators: hasIndicator,
    chainVerified: false,
    potentialRedirects,
    detectedParameters: potentialRedirects.map(p => ({
      param: p.paramName,
      target: p.decodedTarget,
      isEmbeddedUrl: p.isTargetAUrl
    })),
    embeddedUrls,
    notes: hasIndicator
      ? `Static parameter inspection identified ${potentialRedirects.length} potential redirect parameter(s). Inferred offline only; actual HTTP redirect chain has NOT been verified.`
      : 'No static redirect parameters detected. (Offline analysis only; actual HTTP redirect chain not verified).'
  };
}

/**
 * Mode 2: Controlled Safe HTTP Redirect Inspection.
 * Performs step-by-step bounded HTTP redirect tracing without automatic browser navigation.
 * Validates schemes, enforces timeout, stops redirect loops, and blocks private IP addresses.
 * @param {string} initialUrl 
 * @param {Object} options
 * @param {Function} [options.fetcher] - Custom fetcher function (url, opts) => Promise<{ status, headers, error }> for mocks/testing
 * @param {number} [options.maxHops] - Maximum allowed redirects (default: 5)
 * @param {number} [options.reviewThreshold] - Redirects count triggering review (default: 3)
 * @param {number} [options.timeoutMs] - Request timeout in milliseconds (default: 4000)
 * @returns {Promise<Object>} Complete structured redirect inspection report
 */
export async function inspectControlledRedirectChain(initialUrl, options = {}) {
  const config = { ...DEFAULT_REDIRECT_CONFIG, ...options };
  const maxHops = config.maxHops || DEFAULT_REDIRECT_CONFIG.maxHops;
  const reviewThreshold = config.reviewThreshold || DEFAULT_REDIRECT_CONFIG.reviewThreshold;

  const hops = [];
  const seenUrls = new Set();
  let currentUrl = (initialUrl || '').trim();
  let inspectionStatus = REDIRECT_STATUS.COMPLETED;
  let failureReason = null;
  let finalUrl = currentUrl;

  for (let hopIdx = 0; hopIdx <= maxHops; hopIdx++) {
    // 1. Validate Scheme
    let parsedCurrent = parseUrl(currentUrl);
    if (!parsedCurrent.isValid || !['http', 'https'].includes(parsedCurrent.scheme)) {
      inspectionStatus = REDIRECT_STATUS.BLOCKED_DESTINATION;
      failureReason = `Disallowed URL scheme (${parsedCurrent.scheme || 'none'}) on hop #${hopIdx + 1}. Only HTTP and HTTPS are permitted.`;
      hops.push({
        hopIndex: hopIdx + 1,
        url: currentUrl,
        statusCode: null,
        location: null,
        resolvedNextUrl: null,
        isBlocked: true,
        errorReason: failureReason
      });
      break;
    }

    // 2. Defense: Block Private/Internal/Cloud-Metadata Addresses
    if (isProhibitedHostOrIp(parsedCurrent.hostname)) {
      inspectionStatus = REDIRECT_STATUS.BLOCKED_DESTINATION;
      failureReason = `Prohibited private, loopback, or metadata destination blocked: ${parsedCurrent.hostname} on hop #${hopIdx + 1}.`;
      hops.push({
        hopIndex: hopIdx + 1,
        url: currentUrl,
        statusCode: null,
        location: null,
        resolvedNextUrl: null,
        isBlocked: true,
        errorReason: failureReason
      });
      break;
    }

    // 3. Loop Detection
    const normalizedTarget = parsedCurrent.normalizedUrl || currentUrl;
    if (seenUrls.has(normalizedTarget)) {
      inspectionStatus = REDIRECT_STATUS.LOOP_DETECTED;
      failureReason = `Redirect loop detected at ${currentUrl} on hop #${hopIdx + 1}.`;
      hops.push({
        hopIndex: hopIdx + 1,
        url: currentUrl,
        statusCode: null,
        location: null,
        resolvedNextUrl: null,
        isLoop: true,
        errorReason: failureReason
      });
      break;
    }
    seenUrls.add(normalizedTarget);

    // 4. Max Hop Limit Check before request
    if (hopIdx === maxHops) {
      inspectionStatus = REDIRECT_STATUS.MAX_HOPS_EXCEEDED;
      failureReason = `Maximum redirect hop limit (${maxHops}) exceeded without reaching terminal destination.`;
      break;
    }

    // 5. Execute Single Bounded HTTP Probe (Never forward sensitive headers, credentials or cookies)
    let response;
    try {
      if (typeof config.fetcher === 'function') {
        response = await config.fetcher(currentUrl, { timeoutMs: config.timeoutMs });
      } else if (typeof fetch === 'function') {
        // Safe bounded fetch with redirect: 'manual'
        const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), config.timeoutMs) : null;
        try {
          const fetchRes = await fetch(currentUrl, {
            method: 'HEAD',
            redirect: 'manual',
            credentials: 'omit',
            headers: {
              'User-Agent': 'NOVA-SPIRE-LinkSentinel-Scanner/2.0 (Offline-Controlled-Inspection)'
            },
            signal: controller ? controller.signal : undefined
          });
          if (timer) clearTimeout(timer);
          response = {
            status: fetchRes.status,
            headers: {
              get: (header) => fetchRes.headers.get(header)
            }
          };
        } catch (fetchErr) {
          if (timer) clearTimeout(timer);
          if (fetchErr.name === 'AbortError') {
            throw new Error('TIMEOUT');
          }
          throw fetchErr;
        }
      } else {
        throw new Error('No HTTP fetch client available in current runtime environment.');
      }
    } catch (err) {
      if (err.message === 'TIMEOUT' || err.name === 'TimeoutError') {
        inspectionStatus = REDIRECT_STATUS.NETWORK_TIMEOUT;
        failureReason = `Connection timed out after ${config.timeoutMs}ms while contacting ${currentUrl}.`;
      } else {
        inspectionStatus = REDIRECT_STATUS.NETWORK_ERROR;
        failureReason = `Network inspection error on ${currentUrl}: ${err.message}`;
      }
      hops.push({
        hopIndex: hopIdx + 1,
        url: currentUrl,
        statusCode: null,
        location: null,
        resolvedNextUrl: null,
        errorReason: failureReason
      });
      break;
    }

    const statusCode = response.status;
    const locationHeader = response.headers ? (typeof response.headers.get === 'function' ? response.headers.get('location') : response.headers.location) : null;

    // Check if redirect response (301, 302, 303, 307, 308)
    const isRedirectStatus = [301, 302, 303, 307, 308].includes(statusCode);

    if (isRedirectStatus && locationHeader) {
      const nextUrl = resolveRedirectLocation(locationHeader, currentUrl);
      if (!nextUrl) {
        inspectionStatus = REDIRECT_STATUS.FAILED;
        failureReason = `Malformed or unresolvable redirect location header "${locationHeader}" on hop #${hopIdx + 1}.`;
        hops.push({
          hopIndex: hopIdx + 1,
          url: currentUrl,
          statusCode,
          location: locationHeader,
          resolvedNextUrl: null,
          errorReason: failureReason
        });
        break;
      }

      hops.push({
        hopIndex: hopIdx + 1,
        url: currentUrl,
        statusCode,
        location: locationHeader,
        resolvedNextUrl: nextUrl,
        errorReason: null
      });

      // Advance to next URL
      currentUrl = nextUrl;
      finalUrl = nextUrl;
    } else {
      // Terminal destination reached!
      hops.push({
        hopIndex: hopIdx + 1,
        url: currentUrl,
        statusCode,
        location: null,
        resolvedNextUrl: null,
        errorReason: null
      });
      finalUrl = currentUrl;
      inspectionStatus = REDIRECT_STATUS.COMPLETED;
      break;
    }
  }

  // Synthesize transitions and verdict
  return evaluateRedirectInspectionResults({
    mode: 'CONTROLLED_INSPECTION',
    initialUrl,
    finalUrl,
    inspectionStatus,
    failureReason,
    hops,
    reviewThreshold
  });
}

/**
 * Validates and analyzes an explicitly supplied sequence of recorded redirect hops
 * (e.g. for deterministic offline tests or audit trace evaluations).
 * @param {Array<string>} traceArray - Array of URL strings representing [Hop 1, Hop 2, ..., Final Destination]
 * @param {Object} [options]
 * @returns {Object} Structured redirect trace evaluation
 */
export function analyzeSuppliedRedirectTrace(traceArray, options = {}) {
  const config = { ...DEFAULT_REDIRECT_CONFIG, ...options };
  const reviewThreshold = config.reviewThreshold || DEFAULT_REDIRECT_CONFIG.reviewThreshold;

  if (!Array.isArray(traceArray) || traceArray.length === 0) {
    return evaluateRedirectInspectionResults({
      mode: 'SUPPLIED_TRACE',
      initialUrl: null,
      finalUrl: null,
      inspectionStatus: REDIRECT_STATUS.FAILED,
      failureReason: 'No redirect trace records provided.',
      hops: [],
      reviewThreshold
    });
  }

  const rawHops = traceArray.map(item => String(item || '').trim()).filter(Boolean);
  if (rawHops.length === 0) {
    return evaluateRedirectInspectionResults({
      mode: 'SUPPLIED_TRACE',
      initialUrl: null,
      finalUrl: null,
      inspectionStatus: REDIRECT_STATUS.FAILED,
      failureReason: 'Supplied redirect trace contained only empty values.',
      hops: [],
      reviewThreshold
    });
  }

  const hops = [];
  for (let i = 0; i < rawHops.length; i++) {
    const url = rawHops[i];
    const isTerminal = i === rawHops.length - 1;
    const nextUrl = !isTerminal ? rawHops[i + 1] : null;

    // Check if blocked
    const parsed = parseUrl(url);
    const isBlocked = isProhibitedHostOrIp(parsed.hostname);

    hops.push({
      hopIndex: i + 1,
      url,
      statusCode: isTerminal ? 200 : 302,
      location: nextUrl,
      resolvedNextUrl: nextUrl,
      isBlocked,
      errorReason: isBlocked ? `Prohibited destination: ${parsed.hostname}` : null
    });

    if (isBlocked) {
      return evaluateRedirectInspectionResults({
        mode: 'SUPPLIED_TRACE',
        initialUrl: rawHops[0],
        finalUrl: url,
        inspectionStatus: REDIRECT_STATUS.BLOCKED_DESTINATION,
        failureReason: `Prohibited private or metadata destination blocked: ${parsed.hostname} on hop #${i + 1}.`,
        hops,
        reviewThreshold
      });
    }
  }

  return evaluateRedirectInspectionResults({
    mode: 'SUPPLIED_TRACE',
    initialUrl: rawHops[0],
    finalUrl: rawHops[rawHops.length - 1],
    inspectionStatus: REDIRECT_STATUS.COMPLETED,
    failureReason: null,
    hops,
    reviewThreshold
  });
}

/**
 * Common evaluator that transforms raw hops into transitions, checks every destination
 * against the threat intelligence database, applies redirect verdict rules, and generates explanations.
 */
function evaluateRedirectInspectionResults({
  mode,
  initialUrl,
  finalUrl,
  inspectionStatus,
  failureReason,
  hops,
  reviewThreshold
}) {
  const transitions = [];
  const suspiciousIndicators = [];
  let threatMatchFound = null;
  let threatMatchingHop = null;
  let crossDomainTransitions = 0;
  let suspiciousTransitions = 0;

  // Build transitions: N nodes = N - 1 transitions
  for (let i = 0; i < hops.length; i++) {
    const hop = hops[i];
    const parsedHop = parseUrl(hop.url);
    hop.hostname = parsedHop.hostname || '';
    hop.scheme = parsedHop.scheme || '';

    // Check threat database on this specific hop
    if (parsedHop.isValid) {
      const lookupRes = threatDb.lookup(parsedHop.normalizedUrl || hop.url);
      if (lookupRes.matched && !threatMatchFound) {
        threatMatchFound = lookupRes;
        threatMatchingHop = i + 1;
      }
    }

    if (i > 0) {
      const prevHop = hops[i - 1];
      const isCrossDomain = prevHop.hostname && hop.hostname && prevHop.hostname !== hop.hostname;
      if (isCrossDomain) crossDomainTransitions++;

      const isSuspect = Boolean(parsedHop.hasUserInfo || parsedHop.isIpLiteral || hop.isBlocked || hop.isLoop);
      if (isSuspect) suspiciousTransitions++;

      let exp = isCrossDomain
        ? `Cross-domain boundary shift from ${prevHop.hostname} to ${hop.hostname}`
        : `Same-domain redirection on ${hop.hostname}`;

      if (parsedHop.hasUserInfo) {
        exp = `Credential deception detected in URL on hop #${i + 1}`;
        suspiciousIndicators.push(`Hop #${i + 1}: Credential deception detected (@-trick)`);
      } else if (parsedHop.isIpLiteral) {
        exp = `Direct raw IP literal destination address on hop #${i + 1}`;
        suspiciousIndicators.push(`Hop #${i + 1}: Destination uses raw IP address instead of domain`);
      } else if (hop.isBlocked) {
        exp = hop.errorReason || `Destination blocked by safety policy on hop #${i + 1}`;
        suspiciousIndicators.push(exp);
      } else if (hop.isLoop) {
        exp = `Redirect loop detected at hop #${i + 1}`;
        suspiciousIndicators.push(exp);
      }

      transitions.push({
        stepIndex: i,
        fromUrl: prevHop.url,
        fromHost: prevHop.hostname,
        toUrl: hop.url,
        toHost: hop.hostname,
        statusCode: prevHop.statusCode,
        isCrossDomain,
        isSuspicious: isSuspect,
        explanation: exp
      });
    }
  }

  // Count observed redirect hops:
  // For a trace with N nodes, there are N - 1 redirect hops.
  // E.g. A -> B is 1 redirect. A -> B -> C is 2 redirects.
  const redirectCount = Math.max(0, hops.length - 1);

  // Determine Redirect Verdict according to explicit rules:
  let verdict = REDIRECT_VERDICTS.NONE;
  let verdictText = 'No redirects observed';
  let reason = 'Direct URL target with no observed redirect transitions.';

  // Rule 6: Inspection blocked, failed, or timed out
  if (inspectionStatus !== REDIRECT_STATUS.COMPLETED) {
    verdict = REDIRECT_VERDICTS.INCOMPLETE;
    verdictText = 'Redirect Inspection Incomplete';
    reason = failureReason || 'Redirect inspection could not be completed securely.';
  } else if (threatMatchFound) {
    // Rule 5: Redirect reaches confirmed threat intelligence match
    verdict = REDIRECT_VERDICTS.THREAT_MATCH;
    verdictText = 'Threat Intelligence Match in Redirect Chain';
    const rec = threatMatchFound.record;
    reason = `Hop #${threatMatchingHop} (${rec.indicator}) matched ${rec.source} as confirmed ${rec.category.toUpperCase()} targeting "${rec.targetBrand}".`;
  } else if (suspiciousTransitions > 0 || suspiciousIndicators.length > 0) {
    // Rule 4: Redirect chain contains suspicious indicators
    verdict = REDIRECT_VERDICTS.SUSPICIOUS;
    verdictText = 'Suspicious — Review Required';
    reason = `Redirect chain contains suspicious indicator(s): ${suspiciousIndicators.join('; ')}.`;
  } else if (redirectCount >= reviewThreshold) {
    // Rule 3: Multiple redirects observed exceeding threshold
    verdict = REDIRECT_VERDICTS.REVIEW;
    verdictText = 'Multiple Redirects Observed (Review Required)';
    reason = `Observed ${redirectCount} redirect hops, exceeding review threshold (${reviewThreshold}). Multi-hop chains are frequently used in traffic-distribution systems and phishing bypasses.`;
  } else if (redirectCount > 0) {
    // Rule 2: 1-2 redirects observed without suspicious indicators
    verdict = REDIRECT_VERDICTS.BENIGN;
    verdictText = `Observed ${redirectCount} Redirect Hop(s)`;
    reason = `Observed ${redirectCount} redirect hop(s) with standard domain progression. No suspicious indicators detected in redirect chain.`;
  } else {
    // Rule 1: No redirects observed
    verdict = REDIRECT_VERDICTS.NONE;
    verdictText = 'No Redirects Observed';
    reason = 'Destination is reached directly without redirection.';
  }

  // Chain presentation format:
  // Original URL → Redirect 1 → Redirect 2 → Final URL
  let chainSummary = '';
  if (hops.length <= 1) {
    chainSummary = initialUrl || '(None)';
  } else {
    chainSummary = hops.map((h, idx) => {
      if (idx === 0) return `[Original] ${h.url}`;
      if (idx === hops.length - 1) return `[Final] ${h.url}`;
      return `[Hop ${idx}] ${h.url}`;
    }).join(' → ');
  }

  return {
    mode,
    isValidTrace: hops.length > 0,
    inspectionStatus,
    isCompleted: inspectionStatus === REDIRECT_STATUS.COMPLETED,
    failureReason,
    nodeCount: hops.length,
    totalNodes: hops.length,
    hopCount: hops.length,
    redirectCount,
    transitionCount: transitions.length,
    totalTransitions: transitions.length,
    crossDomainTransitions,
    suspiciousTransitions,
    initialUrl,
    finalUrl,
    hops,
    transitions,
    chainSummary,
    suspiciousIndicators,
    riskDetected: verdict === REDIRECT_VERDICTS.SUSPICIOUS || verdict === REDIRECT_VERDICTS.THREAT_MATCH,
    verdict,
    verdictText,
    reason,
    threatMatch: threatMatchFound,
    threatMatchingHop
  };
}
