/**
 * ruleEngine.js - Transparent risk inspection rules for NOVA SPIRE — LinkSentinel
 * 
 * Rules:
 * R1: @-sign / User-Info Trick (High / SUSPICIOUS)
 * R2: Dangerous or Non-Web Schemes (High / SUSPICIOUS)
 * R3: IP Literal + Login/Auth Indicators (High / SUSPICIOUS)
 * R4: Punycode and Hostname Lookalike Indicators (Medium / REVIEW or High / SUSPICIOUS)
 * R5: Locally Maintained Shortened-Link Patterns (Medium / REVIEW)
 * R6: Deceptive Subdomain / Hostname Structures (Medium / REVIEW or High / SUSPICIOUS)
 * R7: Insecure HTTP + Login/Auth Indicators (Medium / REVIEW)
 */

export const RULE_IDS = {
  R1: 'R1_USER_INFO_TRICK',
  R2: 'R2_DANGEROUS_SCHEME',
  R3: 'R3_IP_WITH_LOGIN',
  R4: 'R4_PUNYCODE_LOOKALIKE',
  R5: 'R5_SHORTENED_LINK',
  R6: 'R6_DECEPTIVE_HOSTNAME',
  R7: 'R7_HTTP_LOGIN'
};

// Known common shortening hostnames (locally maintained, offline)
const KNOWN_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'buff.ly',
  'ow.ly',
  'cutt.ly',
  'goo.gl',
  'shorte.st',
  'rb.gy',
  'rebrand.ly',
  's.id',
  'qr.net',
  'tiny.cc'
]);

// Auth/credential keyword patterns in path or query
const LOGIN_KEYWORD_REGEX = /(login|signin|sign-in|log-in|account|password|passcode|credential|authenticate|auth|wallet|secure-login|session|verify|banking)/i;

// Well-known trusted brands often impersonated in subdomains or deceptive labels
const TARGET_BRANDS = [
  'paypal',
  'google',
  'microsoft',
  'apple',
  'netflix',
  'amazon',
  'facebook',
  'instagram',
  'bankofamerica',
  'chase',
  'wellsfargo',
  'binance',
  'coinbase'
];

/**
 * Creates standardized rule finding object.
 */
function createResult(id, name, triggered, severity, explanation, evidence = {}) {
  return {
    id,
    name,
    triggered: Boolean(triggered),
    severity: triggered ? severity : 'NONE', // 'SUSPICIOUS' | 'REVIEW' | 'NONE'
    explanation,
    evidence
  };
}

/**
 * R1: @-sign / User-Info Trick
 * Attackers prepend deceptive domain credentials (e.g. https://google.com@evil.example)
 */
export function evaluateR1(parsed) {
  const hasAt = parsed.originalInput.includes('@') || parsed.hasUserInfo;
  if (hasAt && (parsed.hasUserInfo || parsed.userInfo)) {
    return createResult(
      RULE_IDS.R1,
      '@-sign / User-Info Credential Trick',
      true,
      'SUSPICIOUS',
      'The URL contains an "@" sign in the authority section. Browsers treat content before "@" as username/credentials, redirecting the user to the destination host after the "@". This is a classic phishing deception technique.',
      {
        userInfo: parsed.userInfo || 'detected',
        actualDestination: parsed.hostname
      }
    );
  }
  return createResult(
    RULE_IDS.R1,
    '@-sign / User-Info Credential Trick',
    false,
    'NONE',
    'No user-info credential trick detected.'
  );
}

/**
 * R2: Dangerous or Non-Web Schemes
 * Execution vectors like javascript:, data:, file:, vbscript:
 */
export function evaluateR2(parsed) {
  const scheme = (parsed.scheme || '').toLowerCase();
  const dangerousSchemes = ['javascript', 'data', 'vbscript', 'file', 'blob', 'about'];

  if (dangerousSchemes.includes(scheme) || parsed.isDangerousScheme) {
    return createResult(
      RULE_IDS.R2,
      'Dangerous or Non-Web Scheme',
      true,
      'SUSPICIOUS',
      `The URL specifies a dangerous execution scheme (${scheme}:) which can execute arbitrary script or access local file resources when opened.`,
      { scheme }
    );
  }

  // Non-web/non-standard schemes (e.g., custom protocols or unintended intents)
  const standardWebSchemes = ['http', 'https', 'ftp', 'ftps', 'mailto', 'tel'];
  if (scheme && !standardWebSchemes.includes(scheme)) {
    return createResult(
      RULE_IDS.R2,
      'Non-Standard / Custom Protocol Scheme',
      true,
      'REVIEW',
      `The URL uses an uncommon scheme (${scheme}:) rather than standard web protocols (https/http). Verify handler application before opening.`,
      { scheme }
    );
  }

  return createResult(
    RULE_IDS.R2,
    'Dangerous or Non-Web Scheme',
    false,
    'NONE',
    'Standard safe web scheme detected (HTTP/HTTPS).'
  );
}

/**
 * R3: IP Literal combined with login/auth indicators
 */
export function evaluateR3(parsed) {
  if (parsed.isIpLiteral) {
    const fullResource = `${parsed.pathname} ${parsed.search} ${parsed.hash}`;
    const matchesLogin = LOGIN_KEYWORD_REGEX.test(fullResource);

    if (matchesLogin) {
      const match = fullResource.match(LOGIN_KEYWORD_REGEX);
      return createResult(
        RULE_IDS.R3,
        'IP Literal Host with Credential / Login Target',
        true,
        'SUSPICIOUS',
        `Direct IP address (${parsed.hostname}) used in place of domain name alongside sensitive login/account keywords. Legitimate financial and identity providers rarely direct users to naked IP endpoints for authentication.`,
        {
          ip: parsed.hostname,
          ipVersion: parsed.ipVersion,
          detectedKeyword: match ? match[0] : null
        }
      );
    }

    // IP without login keywords is still unusual for typical public user-facing services
    return createResult(
      RULE_IDS.R3,
      'Naked IP Address Endpoint',
      true,
      'REVIEW',
      `The destination is a numeric IP literal (${parsed.hostname}) rather than a verifiable domain name. Typical legitimate services use domain names with TLS certificates.`,
      {
        ip: parsed.hostname,
        ipVersion: parsed.ipVersion
      }
    );
  }

  return createResult(
    RULE_IDS.R3,
    'IP Literal with Login Indicators',
    false,
    'NONE',
    'URL targets a regular domain name, not a raw IP address.'
  );
}

/**
 * R4: Punycode and hostname lookalike indicators (IDN homograph attack)
 */
export function evaluateR4(parsed) {
  const host = parsed.hostname || '';
  const parts = host.split('.');

  // Punycode detection (starts with xn--)
  const hasPunycode = parts.some(part => part.toLowerCase().startsWith('xn--'));
  if (hasPunycode) {
    const punyParts = parts.filter(p => p.toLowerCase().startsWith('xn--'));
    return createResult(
      RULE_IDS.R4,
      'Punycode / IDN Homograph Lookalike Hostname',
      true,
      'SUSPICIOUS',
      'The domain name contains Punycode (xn--) encoding. Attackers use internationalized domain names with Cyrillic or Greek homoglyphs to visually impersonate familiar brands.',
      {
        punycodeSegments: punyParts,
        hostname: host
      }
    );
  }

  // Mixed character / lookalike leetspeak patterns in brand name contexts (e.g. paypa1, micros0ft)
  for (const brand of TARGET_BRANDS) {
    // Generate common leet replacements: o->0, l->1, i->1/!, e->3, a->4/@
    const leetPattern = brand
      .replace(/o/g, '[o0]')
      .replace(/l/g, '[l1|]')
      .replace(/i/g, '[i1|]')
      .replace(/e/g, '[e3]')
      .replace(/a/g, '[a4]');

    const brandRegex = new RegExp(`\\b${leetPattern}\\b`, 'i');
    for (const part of parts) {
      if (part !== brand && brandRegex.test(part) && !TARGET_BRANDS.includes(part)) {
        return createResult(
          RULE_IDS.R4,
          'Hostname Lookalike / Typosquatting Character Substitution',
          true,
          'SUSPICIOUS',
          `The domain segment "${part}" appears to be a character-substitution lookalike of known target brand "${brand}".`,
          {
            suspiciousSegment: part,
            targetBrand: brand
          }
        );
      }
    }
  }

  return createResult(
    RULE_IDS.R4,
    'Punycode and Lookalike Hostname Indicators',
    false,
    'NONE',
    'No Punycode encoding or character-substitution homoglyphs detected.'
  );
}

/**
 * R5: Locally maintained shortened-link hostname patterns
 */
export function evaluateR5(parsed) {
  const host = (parsed.hostname || '').toLowerCase();
  
  if (KNOWN_SHORTENERS.has(host)) {
    return createResult(
      RULE_IDS.R5,
      'URL Shortener / Obfuscated Redirection Service',
      true,
      'REVIEW',
      `The link points to a known URL shortening service (${host}). Shortened links conceal the ultimate landing destination and intermediate redirects. Offline preview cannot inspect the final endpoint without resolving over the network.`,
      {
        shortenerHost: host
      }
    );
  }

  return createResult(
    RULE_IDS.R5,
    'URL Shortener Detection',
    false,
    'NONE',
    'Domain is not a recognized URL shortener.'
  );
}

/**
 * R6: Deceptive Subdomain / Hostname Structures
 * Examples: paypal.com.attacker.example or google.com-login.attacker.example
 */
export function evaluateR6(parsed) {
  const host = (parsed.hostname || '').toLowerCase();
  if (!host) {
    return createResult(RULE_IDS.R6, 'Deceptive Hostname Structure', false, 'NONE', 'No hostname to evaluate.');
  }

  const parts = host.split('.');
  if (parts.length >= 3) {
    // The registered domain / effective base is the last two labels (in simple TLD models)
    const baseDomain = parts.slice(-2).join('.');
    const subdomains = parts.slice(0, -2);

    for (const brand of TARGET_BRANDS) {
      // Check if a target brand appears in a subdomain label when the base domain is NOT that brand
      const brandInSubdomain = subdomains.some(sub => sub === brand || sub.includes(brand));
      const baseIsBrand = baseDomain.startsWith(brand + '.');

      if (brandInSubdomain && !baseIsBrand) {
        return createResult(
          RULE_IDS.R6,
          'Deceptive Brand Subdomain Impersonation',
          true,
          'SUSPICIOUS',
          `The subdomain contains high-value brand keyword "${brand}", but the actual authoritative registered domain is "${baseDomain}". This structure is designed to mislead users glancing only at the prefix of the URL.`,
          {
            brandFound: brand,
            subdomains: subdomains.join('.'),
            registeredDomain: baseDomain
          }
        );
      }
    }
  }

  // Excessive subdomain nesting (e.g. a.b.c.d.e.example.com)
  if (parts.length > 5) {
    return createResult(
      RULE_IDS.R6,
      'Excessive Subdomain Stacking',
      true,
      'REVIEW',
      `The URL contains unusually deep subdomain hierarchy (${parts.length} levels), which is often used in automated phishing kits to evade domain filters.`,
      {
        depth: parts.length,
        hostname: host
      }
    );
  }

  // Deceptive hyphen-separated brand strings in main label (e.g. paypal-security-update.example)
  for (const brand of TARGET_BRANDS) {
    const mainLabel = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
    if (mainLabel.includes(`${brand}-`) || mainLabel.includes(`-${brand}`)) {
      return createResult(
        RULE_IDS.R6,
        'Brand Keyword Hyphen-Chaining in Domain',
        true,
        'REVIEW',
        `The registered domain label "${mainLabel}" binds known brand "${brand}" with hyphens, often used in spoofed landing pages.`,
        {
          matchedBrand: brand,
          domainLabel: mainLabel
        }
      );
    }
  }

  return createResult(
    RULE_IDS.R6,
    'Deceptive Subdomain / Hostname Structure',
    false,
    'NONE',
    'Hostname structure does not exhibit brand hijacking or deceptive subdomain patterns.'
  );
}

/**
 * R7: HTTP combined with login-related indicators
 */
export function evaluateR7(parsed) {
  const scheme = (parsed.scheme || '').toLowerCase();
  
  if (scheme === 'http') {
    const fullResource = `${parsed.pathname} ${parsed.search} ${parsed.hash}`;
    const matchesLogin = LOGIN_KEYWORD_REGEX.test(fullResource);

    if (matchesLogin) {
      const match = fullResource.match(LOGIN_KEYWORD_REGEX);
      return createResult(
        RULE_IDS.R7,
        'Unencrypted HTTP with Authentication Target',
        true,
        'REVIEW',
        `The link uses unencrypted plain HTTP transport to a resource containing sensitive authentication keyword "${match ? match[0] : 'login'}". Plaintext submission exposes credentials to interception and tampering on local networks.`,
        {
          scheme: 'http',
          detectedKeyword: match ? match[0] : null
        }
      );
    }

    return createResult(
      RULE_IDS.R7,
      'Insecure Plaintext HTTP Protocol',
      true,
      'REVIEW',
      'The link uses unencrypted HTTP transport rather than modern HTTPS with TLS encryption. Data in transit is vulnerable to tampering or passive eavesdropping.',
      {
        scheme: 'http'
      }
    );
  }

  return createResult(
    RULE_IDS.R7,
    'Insecure HTTP with Login Indicators',
    false,
    'NONE',
    'URL uses encrypted HTTPS or non-HTTP safe scheme.'
  );
}

/**
 * Executes all 7 transparent rules against a parsed URL.
 * @param {Object} parsed - Result of parseUrl()
 * @returns {Array<Object>} List of rule evaluation objects
 */
export function evaluateAllRules(parsed) {
  if (!parsed || !parsed.isValid) {
    return [
      createResult(
        'PARSE_VALIDATION',
        'Malformed Input / Unparseable URL',
        true,
        'SUSPICIOUS',
        `The provided input could not be safely validated as a structured URL: ${parsed?.parseError || 'Unknown syntax failure'}.`,
        { parseError: parsed?.parseError || 'Syntax error' }
      )
    ];
  }

  return [
    evaluateR1(parsed),
    evaluateR2(parsed),
    evaluateR3(parsed),
    evaluateR4(parsed),
    evaluateR5(parsed),
    evaluateR6(parsed),
    evaluateR7(parsed)
  ];
}
