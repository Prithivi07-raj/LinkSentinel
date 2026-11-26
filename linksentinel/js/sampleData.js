/**
 * sampleData.js - Preset curated sample links for testing and interactive evaluation
 * 
 * Uses RFC-reserved .example domains and documentation IPs.
 */

export const SAMPLE_LINKS = [
  {
    category: 'Benign Standard Link',
    label: 'Clean HTTPS Reference Documentation',
    url: 'https://docs.example/security/architecture'
  },
  {
    category: 'Benign with Query & Port',
    label: 'Internal Development Portal',
    url: 'https://portal.example:8443/dashboard?project=nova&view=metrics#summary'
  },
  {
    category: 'R1 Attack Vector',
    label: 'Credential Deception (@-sign trick)',
    url: 'https://paypal.example:verify-account@phishing-target.example/portal'
  },
  {
    category: 'R2 Attack Vector',
    label: 'Dangerous Script Execution (javascript:)',
    url: 'javascript:alert(document.domain)'
  },
  {
    category: 'R3 Attack Vector',
    label: 'Documentation IP with Credential Path',
    url: 'http://192.0.2.14/login.php?action=auth'
  },
  {
    category: 'R4 Attack Vector',
    label: 'Homograph Attack (Punycode)',
    url: 'https://xn--pple-43d.example/support'
  },
  {
    category: 'R4 Attack Vector',
    label: 'Typosquatting Substitution (paypa1)',
    url: 'https://paypa1.example/security-check'
  },
  {
    category: 'R5 Review Indicator',
    label: 'Known Link Shortener Service',
    url: 'https://bit.ly/3xCyberShield'
  },
  {
    category: 'R6 Attack Vector',
    label: 'Deceptive Brand Subdomain Stacking',
    url: 'https://google.accounts.phishing-collector.example/auth'
  },
  {
    category: 'R7 Review Indicator',
    label: 'Insecure Plaintext HTTP Authentication',
    url: 'http://auth.example/signin'
  }
];
