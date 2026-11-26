/**
 * ruleCatalog.js - Canonical Rule Explanations, Criteria, Limitations, and Examples
 * for NOVA SPIRE — LinkSentinel
 * 
 * Provides transparent education on the 7 offline heuristics.
 */

import { RULE_IDS } from './ruleEngine.js';

export const RULE_CATALOG = [
  {
    id: RULE_IDS.R1,
    name: '@-sign / User-Info Credential Trick',
    shortName: 'Credential Trick (@)',
    severity: 'SUSPICIOUS',
    category: 'Authority Spoofing',
    condition: 'URL authority section contains an "@" sign or username/password credentials preceding the host.',
    whyRisky: 'Standard web browsers treat characters before the "@" as authentication credentials and connect to the host that follows it. Attackers construct strings like "https://legitimate-service.example@evil-phish.example" to trick users into believing they are visiting the legitimate brand.',
    limitations: 'Detects literal presence of user-info authority tricks. Cannot prevent legitimate HTTP Basic Auth usage on authenticated internal enterprise portals (handled with clear explanation).',
    exampleAttack: 'https://paypal.example:verify-token@attacker-portal.example/signin',
    exampleBenign: 'https://docs.example/security/guidelines'
  },
  {
    id: RULE_IDS.R2,
    name: 'Dangerous or Non-Web Schemes',
    shortName: 'Dangerous Scheme',
    severity: 'SUSPICIOUS / REVIEW',
    category: 'Execution Vector',
    condition: 'URL utilizes client execution schemes (javascript:, data:, file:, vbscript:) or non-standard protocol handlers.',
    whyRisky: 'Opening "javascript:" or "data:" links inside browsers or embedded webviews executes client-side script in the current origin context or renders unvetted DOM payloads, leading to immediate XSS or local file exposure.',
    limitations: 'Flags known dangerous schemes and unusual protocol schemes. Does not validate OS-registered custom application URIs beyond heuristic alerting.',
    exampleAttack: 'javascript:alert(document.cookie)',
    exampleBenign: 'https://portal.example:8443/dashboard'
  },
  {
    id: RULE_IDS.R3,
    name: 'IP Literal with Login Indicators',
    shortName: 'Raw IP Authentication',
    severity: 'SUSPICIOUS / REVIEW',
    category: 'Host Anomaly',
    condition: 'Host is an IPv4 or IPv6 address literal rather than a verified registered domain, especially when coupled with authentication paths or queries.',
    whyRisky: 'Legitimate public identity providers and banking institutions mandate verifiable domain names with TLS certificates. Direct IP destinations bypass domain-reputation registries and are prevalent in disposable phishing infrastructure.',
    limitations: 'Internal development environments, routers, and IoT setups often use local IP addresses (e.g., 192.168.1.1). Flagged for review to alert users of non-domain endpoints.',
    exampleAttack: 'http://192.0.2.14/login.php?action=auth',
    exampleBenign: 'https://portal.example/welcome'
  },
  {
    id: RULE_IDS.R4,
    name: 'Punycode & Lookalike Indicators',
    shortName: 'Homoglyph / Punycode',
    severity: 'SUSPICIOUS',
    category: 'Visual Impersonation',
    condition: 'Domain name contains Internationalized Domain Name Punycode ("xn--") or common leetspeak character substitutions (e.g. 0 for o, 1 for l/i) for monitored high-value brands.',
    whyRisky: 'Homograph attacks use Cyrillic or Greek characters that are visually identical to Latin characters (e.g., Cyrillic "а" vs Latin "a"). Punycode visually mimics genuine domains while routing traffic to adversary servers.',
    limitations: 'Punycode is also legitimately used by authentic multilingual international domains worldwide. Static offline inspection identifies potential visual spoofing candidates for user awareness.',
    exampleAttack: 'https://xn--pple-43d.example/support or https://paypa1.example/verify',
    exampleBenign: 'https://apple.com (genuine root domain)'
  },
  {
    id: RULE_IDS.R5,
    name: 'URL Shortener / Obfuscated Redirection',
    shortName: 'Shortened Link',
    severity: 'REVIEW',
    category: 'Destination Concealment',
    condition: 'Hostname matches locally curated list of common URL shortening and redirection services (bit.ly, tinyurl.com, t.co, etc.).',
    whyRisky: 'Shortened links hide the actual landing destination, protocol, and path. Threat actors regularly wrap phishing URLs in shorteners to evade superficial QR and message content filters.',
    limitations: 'Because LinkSentinel is 100% air-gapped and makes zero outbound HTTP requests, it cannot expand shorteners to reveal the final unshortened URL without compromising offline privacy.',
    exampleAttack: 'https://bit.ly/3xCyberShield',
    exampleBenign: 'https://docs.example/api'
  },
  {
    id: RULE_IDS.R6,
    name: 'Deceptive Subdomain Structures',
    shortName: 'Subdomain Deception',
    severity: 'SUSPICIOUS / REVIEW',
    category: 'Structural Impersonation',
    condition: 'High-value brand keywords placed inside subdomains of a different registered domain (e.g., brand.attacker.example), excessive subdomain stacking (>5 levels), or brand-hyphen chaining.',
    whyRisky: 'Mobile address bars and QR scanners often truncate long URLs, showing only the beginning (e.g., "https://paypal.com..."). The actual root destination is controlled by the attacker.',
    limitations: 'Heuristic evaluation looks at high-value targets and subdomain nesting. Legitimate third-party integrations with branded subdomains will trigger a review warning.',
    exampleAttack: 'https://google.accounts.phishing-collector.example/auth',
    exampleBenign: 'https://portal.example/docs'
  },
  {
    id: RULE_IDS.R7,
    name: 'Insecure Plaintext HTTP Protocol',
    shortName: 'Insecure HTTP Transport',
    severity: 'REVIEW',
    category: 'Transport Security',
    condition: 'URL uses unencrypted plaintext HTTP transport, with heightened severity if targeting authentication or login keywords.',
    whyRisky: 'Plaintext HTTP traffic transmits credentials, cookies, and tokens in unencrypted form over local Wi-Fi and ISP networks, exposing users to adversary-in-the-middle (AiTM) sniffing and payload injection.',
    limitations: 'Does not test whether the server enforces an automated HTTP-to-HTTPS 301/302 upgrade, as network probes are strictly prohibited in offline mode.',
    exampleAttack: 'http://auth.example/signin',
    exampleBenign: 'https://secure.example/signin'
  }
];
