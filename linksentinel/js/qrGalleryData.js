/**
 * qrGalleryData.js - 28 Built-in QR Gallery Definitions and Metadata
 * for NOVA SPIRE — LinkSentinel
 * 
 * 100% Offline Educational and Defensive Testing Dataset.
 * Uses RFC-reserved .example domains, documentation IPs (RFC 5737),
 * and inert synthetic non-URL schemas.
 */

export const QR_GALLERY_CATEGORIES = {
  SAFE: 'Safe Demonstration',
  SUSPICIOUS: 'Suspicious-Pattern Demonstration',
  NON_WEB_VARIETY: 'Specialized Formats & Non-Web Payloads'
};

export const QR_GALLERY_ITEMS = [
  // ==========================================
  // Category A: Safe Demonstration (1 - 10)
  // ==========================================
  {
    id: 'QR-SAFE-01',
    filename: 'qr-safe-01-standard-https.png',
    name: 'Standard HTTPS Web Target',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'HTTP_URL',
    displayCategory: 'Safe Demonstration',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://portal.example/',
    description: 'Standard secure web destination with standard TLS scheme and registered apex domain.'
  },
  {
    id: 'QR-SAFE-02',
    filename: 'qr-safe-02-path-navigation.png',
    name: 'HTTPS URL with Deep Path',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'HTTP_URL',
    displayCategory: 'Safe Demonstration',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://security.example/advisories/offline-screening',
    description: 'Clean hierarchical path navigation pointing to offline technical documentation.'
  },
  {
    id: 'QR-SAFE-03',
    filename: 'qr-safe-03-query-params.png',
    name: 'HTTPS URL with Search Query',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'HTTP_URL',
    displayCategory: 'Safe Demonstration',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://search.example/find?query=heuristics&lang=en',
    description: 'Harmless query parameters specifying search terms and language preference.'
  },
  {
    id: 'QR-SAFE-04',
    filename: 'qr-safe-04-docs-architecture.png',
    name: 'Documentation Reference Portal',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'HTTP_URL',
    displayCategory: 'Safe Demonstration',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://docs.example/architecture/linksentinel-overview',
    description: 'Verified technical specifications and architectural documentation on .example domain.'
  },
  {
    id: 'QR-SAFE-05',
    filename: 'qr-safe-05-edu-portal.png',
    name: 'Educational Campus Notice',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'HTTP_URL',
    displayCategory: 'Safe Demonstration',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://campus.example/curriculum/computer-science',
    description: 'Legitimate higher-education campus portal and syllabus reference.'
  },
  {
    id: 'QR-SAFE-06',
    filename: 'qr-safe-06-store-catalog.png',
    name: 'E-Commerce Catalog Link',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'HTTP_URL',
    displayCategory: 'Safe Demonstration',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://store.example/products/hardware-security-key',
    description: 'Product catalog URL with harmless nested catalog identifiers.'
  },
  {
    id: 'QR-SAFE-07',
    filename: 'qr-safe-07-contact-card.png',
    name: 'Contact Information (vCard)',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'CONTACT_VCARD',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'BEGIN:VCARD\nVERSION:3.0\nFN:Nova Security Officer\nORG:NOVA SPIRE\nTITLE:Incident Responder\nEMAIL:security@example.com\nEND:VCARD',
    description: 'Inert vCard contact card. Treated safely as contact metadata, not a web link.'
  },
  {
    id: 'QR-SAFE-08',
    filename: 'qr-safe-08-wifi-config.png',
    name: 'Wi-Fi Network Configuration',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'WIFI_CONFIG',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'WIFI:T:WPA;S:Lab_Isolated_Net;P:SyntheticPassphraseOnly123;;',
    description: 'Wi-Fi access credential schema using synthetic test passphrase. Non-executable.'
  },
  {
    id: 'QR-SAFE-09',
    filename: 'qr-safe-09-plain-text.png',
    name: 'Plain-Text Meeting Room Note',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'PLAIN_TEXT',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'LinkSentinel offline test: Room B-204 Security Briefing at 14:00.',
    description: 'Pure informational text. Does not trigger URL analysis or web navigation.'
  },
  {
    id: 'QR-SAFE-10',
    filename: 'qr-safe-10-mailto-dispatch.png',
    name: 'Email Dispatch (mailto:)',
    category: QR_GALLERY_CATEGORIES.SAFE,
    payloadType: 'EMAIL_MESSAGE',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'mailto:incident-response@example.com?subject=Synthetic%20Alert',
    description: 'Standard mailto URI targeting a reserved test mailbox. Non-web payload.'
  },

  // ==========================================
  // Category B: Suspicious-Pattern (11 - 20)
  // ==========================================
  {
    id: 'QR-SUSP-11',
    filename: 'qr-susp-11-plaintext-http.png',
    name: 'Unencrypted HTTP Link',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'UNDER_REVIEW',
    payload: 'http://auth.example/session-init',
    description: 'Triggers R7 (Plaintext HTTP). Sensitive authentication resource transmitted in cleartext.'
  },
  {
    id: 'QR-SUSP-12',
    filename: 'qr-susp-12-userinfo-deception.png',
    name: 'User-Info Credential Deception',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'SUSPICIOUS',
    payload: 'https://paypal.example:verify-login@phishing-target.example/portal',
    description: 'Triggers R1 (User-Info Trick). Exploits RFC 3986 @ authority separator to camouflage actual host.'
  },
  {
    id: 'QR-SUSP-13',
    filename: 'qr-susp-13-subdomain-stacking.png',
    name: 'Misleading Subdomain Stacking',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'SUSPICIOUS',
    payload: 'https://portal.bank.security.update.deceptive-site.example/login',
    description: 'Triggers R6 (Subdomain Stacking). Stacks 5+ subdomains mimicking trusted institutions.'
  },
  {
    id: 'QR-SUSP-14',
    filename: 'qr-susp-14-suspicious-path.png',
    name: 'Suspicious Auth Keyword on HTTP',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'UNDER_REVIEW',
    payload: 'http://services.example/wp-login.php?action=verify_credentials',
    description: 'Triggers R7 with sensitive authentication keywords on unencrypted HTTP channel.'
  },
  {
    id: 'QR-SUSP-15',
    filename: 'qr-susp-15-ip-address-host.png',
    name: 'Direct IPv4 Host Address',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'SUSPICIOUS',
    payload: 'http://192.0.2.14/login.php?action=auth',
    description: 'Triggers R3 (IP Address Host) & R7. Bypasses DNS hostname resolution using documentation IP.'
  },
  {
    id: 'QR-SUSP-16',
    filename: 'qr-susp-16-redirect-parameter.png',
    name: 'Open Redirect Target Parameter',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://gateway.example/oauth/redirect?next=https%3A%2F%2Fexternal.example%2Fcallback',
    description: 'Contains a redirect parameter candidate. Demonstrates inspection of query-embedded URLs.'
  },
  {
    id: 'QR-SUSP-17',
    filename: 'qr-susp-17-shortened-link.png',
    name: 'Shortened Link Aggregator',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'UNDER_REVIEW',
    payload: 'https://bit.ly/3xOfflineCyberDefense',
    description: 'Triggers R5 (Shortened Link). Conceals true destination behind a redirect redirection service.'
  },
  {
    id: 'QR-SUSP-18',
    filename: 'qr-susp-18-executable-scheme.png',
    name: 'Executable Script Scheme (javascript:)',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'DANGEROUS_SCHEME',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'SUSPICIOUS',
    payload: 'javascript:alert(document.cookie)',
    description: 'Triggers R2 (Dangerous Scheme). Script execution scheme blocked from execution and flagged high-risk.'
  },
  {
    id: 'QR-SUSP-19',
    filename: 'qr-susp-19-malformed-scheme.png',
    name: 'Malformed Protocol Prefix',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https:///portal.example//access??param===bad',
    description: 'Malformed triple slash and corrupted query characters parsed safely by robust parser.'
  },
  {
    id: 'QR-SUSP-20',
    filename: 'qr-susp-20-long-obfuscation-path.png',
    name: 'Unusually Long Path & Parameter String',
    category: QR_GALLERY_CATEGORIES.SUSPICIOUS,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'https://portal.example/session/v2/authenticate/redirect-token-gateway/session-handler-verification-checkpoint?user_auth_token=8f9a2b1c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0&scope=read_write_admin_access&state=encrypted_offline_signature_verification_hash_payload_buffer_2026',
    description: 'Deep path traversal with high parameter length used in social-engineering obfuscation.'
  },

  // ==========================================
  // Category C: Additional QR Variety (21 - 28)
  // ==========================================
  {
    id: 'QR-SPEC-21',
    filename: 'qr-spec-21-telephone-dial.png',
    name: 'Telephone Dial Instruction (tel:)',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'TELEPHONE',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'tel:+15550199283',
    description: 'Fictional 555 telephony number. Evaluated as inert tel URI without dialing.'
  },
  {
    id: 'QR-SPEC-22',
    filename: 'qr-spec-22-sms-dispatch.png',
    name: 'SMS Messaging Payload (sms:)',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'SMS_MESSAGE',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'sms:+15550183742?body=LinkSentinel%20Test%20Code',
    description: 'Synthetic SMS draft payload. Protected from native client execution.'
  },
  {
    id: 'QR-SPEC-23',
    filename: 'qr-spec-23-geo-coordinates.png',
    name: 'Geographic Coordinates (geo:)',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'GEOLOCATION',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'geo:37.7749,-122.4194;u=35',
    description: 'Latitude and longitude coordinates for defensive mapping test.'
  },
  {
    id: 'QR-SPEC-24',
    filename: 'qr-spec-24-calendar-event.png',
    name: 'Calendar Event (iCalendar)',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'CALENDAR_EVENT',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: 'BEGIN:VEVENT\nSUMMARY:NOVA SPIRE Incident Review\nLOCATION:Lab B\nDTSTART:20261020T100000Z\nDTEND:20261020T110000Z\nEND:VEVENT',
    description: 'Inert iCalendar event definition with synthetic meeting parameters.'
  },
  {
    id: 'QR-SPEC-25',
    filename: 'qr-spec-25-json-object.png',
    name: 'Structured JSON Telemetry Payload',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'JSON_DATA',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: 'NO_RULES_TRIGGERED',
    payload: '{"schema":"linksentinel/v2","testCase":"offline-json","status":"inert","rulesChecked":7,"safe":true}',
    description: 'Structured JSON data block parsed as text data without JavaScript eval.'
  },
  {
    id: 'QR-SPEC-26',
    filename: 'qr-spec-26-unicode-punycode.png',
    name: 'IDN Unicode Domain (Homograph Candidate)',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'HTTP_URL',
    displayCategory: 'Suspicious Pattern',
    isUrlCandidate: true,
    expectedVerdict: 'SUSPICIOUS',
    payload: 'https://xn--pple-43d.example/support',
    description: 'Triggers R4 (Homograph / Punycode). Internationalized domain name concealing character spoofing.'
  },
  {
    id: 'QR-SPEC-27',
    filename: 'qr-spec-27-custom-app-scheme.png',
    name: 'Custom Mobile App Intent (customprotocol:)',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'CUSTOM_SCHEME',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: true,
    expectedVerdict: 'UNDER_REVIEW',
    payload: 'customprotocol://oauth/authorize?app=security_module',
    description: 'Third-party application intent protocol. Flagged for review to prevent silent app invocation.'
  },
  {
    id: 'QR-SPEC-28',
    filename: 'qr-spec-28-invalid-noise.png',
    name: 'Corrupted Image / Non-QR Pattern',
    category: QR_GALLERY_CATEGORIES.NON_WEB_VARIETY,
    payloadType: 'PLAIN_TEXT',
    displayCategory: 'Non-URL Content',
    isUrlCandidate: false,
    expectedVerdict: null,
    isDeliberatelyInvalid: true,
    payload: 'INVALID_NOISE_NON_QR',
    description: 'Deliberately corrupted image fixture without QR finder patterns for decoder error handling verification.'
  }
];
