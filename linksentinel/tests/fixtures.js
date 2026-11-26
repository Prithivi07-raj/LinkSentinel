/**
 * fixtures.js - Synthetic test fixtures for NOVA SPIRE — LinkSentinel
 * 
 * Strict compliance:
 * - Uses reserved .example, .test, .invalid domains (RFC 2606 / RFC 6761)
 * - Uses documentation-only IPv4 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 - RFC 5737)
 * - Uses documentation-only IPv6 (2001:db8::/32 - RFC 3849)
 * - Includes benign examples, suspicious patterns, malformed input and false-positive edge cases.
 */

export const FIXTURES = {
  // Benign standard links
  BENIGN: [
    {
      name: 'Standard HTTPS clean link',
      url: 'https://portal.example/docs/readme',
      expectedVerdict: 'NO RULE TRIGGERED',
      expectedTriggerCount: 0
    },
    {
      name: 'HTTPS with query and hash parameters',
      url: 'https://shop.example/items?category=books&id=102#reviews',
      expectedVerdict: 'NO RULE TRIGGERED',
      expectedTriggerCount: 0
    },
    {
      name: 'Safe domain with port',
      url: 'https://internal.example:8443/dashboard',
      expectedVerdict: 'NO RULE TRIGGERED',
      expectedTriggerCount: 0
    }
  ],

  // R1: @-sign / user-info trick
  R1_USER_INFO: [
    {
      name: 'Credential user-info trick spoofing trusted brand',
      url: 'https://paypal.example:security@phishing.example/update',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R1_USER_INFO_TRICK'
    },
    {
      name: 'Simple username trick before destination',
      url: 'https://support.example@attacker.example/help',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R1_USER_INFO_TRICK'
    }
  ],

  // R2: Dangerous or non-web schemes
  R2_DANGEROUS_SCHEMES: [
    {
      name: 'Inline javascript execution vector',
      url: 'javascript:alert(document.cookie)',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R2_DANGEROUS_SCHEME'
    },
    {
      name: 'Data URI HTML payload',
      url: 'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R2_DANGEROUS_SCHEME'
    },
    {
      name: 'Local file scheme access',
      url: 'file:///etc/passwd',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R2_DANGEROUS_SCHEME'
    },
    {
      name: 'Custom non-standard protocol scheme',
      url: 'customprotocol://launch?action=exec',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R2_DANGEROUS_SCHEME'
    }
  ],

  // R3: IP literals with login indicators
  R3_IP_WITH_LOGIN: [
    {
      name: 'IPv4 documentation address with login path',
      url: 'http://192.0.2.1/login.php',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R3_IP_WITH_LOGIN'
    },
    {
      name: 'IPv4 documentation address with account query',
      url: 'https://198.51.100.25/portal?view=account&verify=true',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R3_IP_WITH_LOGIN'
    },
    {
      name: 'Naked documentation IPv4 without login keywords',
      url: 'https://203.0.113.15/static/image.png',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R3_IP_WITH_LOGIN'
    }
  ],

  // R4: Punycode and lookalikes
  R4_PUNYCODE_LOOKALIKE: [
    {
      name: 'Punycode internationalized domain (IDN)',
      url: 'https://xn--pple-43d.example/store',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R4_PUNYCODE_LOOKALIKE'
    },
    {
      name: 'Typosquatting leet substitution (paypa1)',
      url: 'https://paypa1.example/verify',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R4_PUNYCODE_LOOKALIKE'
    }
  ],

  // R5: Shortened links
  R5_SHORTENERS: [
    {
      name: 'bit.ly short link',
      url: 'https://bit.ly/3xSampleCode',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R5_SHORTENED_LINK'
    },
    {
      name: 'tinyurl.com short link',
      url: 'https://tinyurl.com/preview-xyz',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R5_SHORTENED_LINK'
    }
  ],

  // R6: Deceptive subdomain / hostname structures
  R6_DECEPTIVE_HOSTNAME: [
    {
      name: 'Brand deceptive subdomain prepended to foreign host',
      url: 'https://paypal.evil-phish.example/webapps/mpp/home',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R6_DECEPTIVE_HOSTNAME'
    },
    {
      name: 'Google auth subdomain spoofing',
      url: 'https://google.accounts.attacker.example/signin',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R6_DECEPTIVE_HOSTNAME'
    },
    {
      name: 'Excessive subdomain depth evasion',
      url: 'https://a.b.c.d.e.deep-sub.example/index',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R6_DECEPTIVE_HOSTNAME'
    }
  ],

  // R7: HTTP with login indicators
  R7_HTTP_LOGIN: [
    {
      name: 'Insecure HTTP with login keyword in path',
      url: 'http://auth.example/user/login',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R7_HTTP_LOGIN'
    },
    {
      name: 'Insecure plaintext HTTP standard site',
      url: 'http://docs.example/page',
      expectedVerdict: 'REVIEW',
      expectedRule: 'R7_HTTP_LOGIN'
    }
  ],

  // Edge cases & Malformed inputs
  EDGE_CASES: [
    {
      name: 'Empty string input',
      url: '',
      expectedVerdict: 'SUSPICIOUS',
      isMalformed: true
    },
    {
      name: 'Whitespace only input',
      url: '    ',
      expectedVerdict: 'SUSPICIOUS',
      isMalformed: true
    },
    {
      name: 'Scheme-less standard URL (auto-completed)',
      url: 'portal.example/welcome',
      expectedVerdict: 'REVIEW', // Defaults to http, triggers R7
      expectedRule: 'R7_HTTP_LOGIN'
    },
    {
      name: 'IPv6 documentation address literal',
      url: 'http://[2001:db8::1]/login',
      expectedVerdict: 'SUSPICIOUS',
      expectedRule: 'R3_IP_WITH_LOGIN'
    }
  ]
};
