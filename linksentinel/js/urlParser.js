/**
 * urlParser.js - Robust offline URL parser for NOVA SPIRE — LinkSentinel
 * 
 * Safely parses URLs, extracting components without triggering network requests
 * or evaluating untrusted strings. Handles user-info, IP literals, malformed inputs,
 * missing schemes, and dangerous schemes.
 */

const DANGEROUS_SCHEMES = new Set([
  'javascript',
  'data',
  'vbscript',
  'file',
  'blob',
  'about'
]);

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
const IPV6_REGEX = /^\[([a-fA-F0-9:]+)\]$/;

/**
 * Parses raw input into detailed URL components.
 * @param {string} rawInput 
 * @returns {Object} Structured parse result
 */
export function parseUrl(rawInput) {
  const originalInput = typeof rawInput === 'string' ? rawInput : String(rawInput || '');
  const trimmed = originalInput.trim();

  const result = {
    originalInput,
    trimmed,
    isValid: false,
    scheme: '',
    username: '',
    password: '',
    userInfo: '',
    hasUserInfo: false,
    hostname: '',
    rawHostname: '',
    port: '',
    pathname: '',
    search: '',
    queryParams: {},
    hash: '',
    isIpLiteral: false,
    ipVersion: null,
    isDangerousScheme: false,
    schemeMissing: false,
    parseError: null
  };

  if (!trimmed) {
    result.parseError = 'Input string is empty or whitespace.';
    return result;
  }

  // Pre-check for dangerous scheme like javascript:alert(1) or data:text/html
  const leadingSchemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (leadingSchemeMatch) {
    const rawScheme = leadingSchemeMatch[1].toLowerCase();
    if (DANGEROUS_SCHEMES.has(rawScheme)) {
      result.isDangerousScheme = true;
      result.scheme = rawScheme;
      // In dangerous schemes, rest might be opaque payload or script
      const rest = trimmed.slice(leadingSchemeMatch[0].length);
      result.pathname = rest;
      result.isValid = true;
      return result;
    }
  }

  // Attempt URL parse. If no scheme is detected, handle missing scheme.
  let workingUrl = trimmed;
  let schemeExplicit = false;

  if (leadingSchemeMatch) {
    schemeExplicit = true;
    result.scheme = leadingSchemeMatch[1].toLowerCase();
  } else {
    // Protocol-relative (//example.com) or scheme-less (example.com/path)
    result.schemeMissing = true;
    if (trimmed.startsWith('//')) {
      workingUrl = 'http:' + trimmed;
    } else {
      workingUrl = 'http://' + trimmed;
    }
    result.scheme = 'http'; // Default assumption for inspection
  }

  try {
    const parsed = new URL(workingUrl);

    // If explicit scheme was present, take the normalized parsed protocol without trailing colon
    if (schemeExplicit) {
      result.scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
    }

    result.username = parsed.username || '';
    result.password = parsed.password || '';
    result.userInfo = result.username + (result.password ? `:${result.password}` : '');
    result.hasUserInfo = Boolean(result.username || result.password);

    // Hostname normalization and inspection
    result.rawHostname = parsed.hostname;
    result.hostname = parsed.hostname.toLowerCase();
    result.port = parsed.port || '';
    result.pathname = parsed.pathname || '/';
    result.search = parsed.search || '';
    result.hash = parsed.hash || '';

    // Parse query params safely
    const params = {};
    for (const [key, val] of parsed.searchParams.entries()) {
      if (params[key] === undefined) {
        params[key] = val;
      } else if (Array.isArray(params[key])) {
        params[key].push(val);
      } else {
        params[key] = [params[key], val];
      }
    }
    result.queryParams = params;

    // Detect IP literals
    if (IPV4_REGEX.test(result.hostname)) {
      result.isIpLiteral = true;
      result.ipVersion = 'IPv4';
    } else if (IPV6_REGEX.test(result.rawHostname) || result.hostname.startsWith('[') || /^[0-9a-fA-F:]+$/.test(result.hostname)) {
      result.isIpLiteral = true;
      result.ipVersion = 'IPv6';
    }

    // Check scheme safety
    if (DANGEROUS_SCHEMES.has(result.scheme)) {
      result.isDangerousScheme = true;
    }

    result.isValid = true;
  } catch (err) {
    result.isValid = false;
    result.parseError = err.message || 'Malformed URL format';
    
    // Fallback best-effort extraction for malformed links
    const manualUserInfo = trimmed.match(/^([a-zA-Z]+:\/\/)?([^/@\s]+)@/);
    if (manualUserInfo) {
      result.hasUserInfo = true;
      result.userInfo = manualUserInfo[2];
    }
  }

  return result;
}
