# NOVA SPIRE — LinkSentinel

> **Explainable QR & Link Risk Screening**  
> Air-gapped, zero-network, explainable cybersecurity engine built with pure vanilla web standards.

---

## 1. Overview & Purpose

**NOVA SPIRE — LinkSentinel** is an explainable URL and QR code link risk inspection application designed to protect users against social engineering, deceptive links, homograph attacks, and credential phishing without compromising user privacy.

Most security checkers submit analyzed URLs to remote scanning APIs, inadvertently leaking confidential tokens, internal staging endpoints, or user browsing metadata. **LinkSentinel operates 100% offline**:
- **Zero remote API calls**
- **Zero external libraries, frameworks, or runtime dependencies**
- **Zero remote fonts or CDNs**
- **Zero DNS lookups or HTTP probes** to destination servers

---

## 2. Architecture & Modules

The application is structured into modular Vanilla JavaScript ES modules:

```
linksentinel/
├── index.html           # Single-page interface (Dashboard, Analyze, QR Scanner, Rules, Lab, History, Full Report)
├── css/
│   ├── styles.css       # Dark navy theme, cyan/teal accents, responsive cards, print stylesheet
│   └── responsive.css   # Fluid layouts, collapsible mobile drawer, touch-friendly controls
├── js/
│   ├── app.js           # Single-page controller, session-only history & safe DOM rendering
│   ├── urlParser.js     # Robust offline URL decomposition & normalization
│   ├── ruleEngine.js    # 7 transparent explainable risk detection rules
│   ├── verdictEngine.js # Deterministic verdict aggregation (SUSPICIOUS / REVIEW / NO TRIGGER)
│   ├── ruleCatalog.js   # Canonical rule documentation, risk mechanics, limits & examples
│   ├── sampleData.js    # Synthetic RFC-reserved reference presets
│   ├── qrDecoder.js     # Pure offline QR locator & pixel classification pipeline
│   ├── qrFixtures.js    # Synthetic offline QR pattern generator
│   ├── scanReport.js    # Standardized scan report schema, offline JSON & PDF exporters
│   ├── testRunner.js    # Dual-environment test runner (Node.js CLI & In-Browser Test Lab)
│   └── vendor/          # Bundled offline libraries (Zero CDNs / Zero Network)
│       ├── jsQR.js      # Bundled jsQR v1.4.0 (Apache-2.0)
│       ├── qrcode.js    # Bundled qrcode-generator v2.0.4 (MIT)
│       └── README.md    # Upstream provenance & license documentation
├── test-assets/qr/      # Locally generated real PNG QR fixtures
│   ├── qr-benign.png    # Valid benign URL QR fixture
│   ├── qr-deceptive.png # Valid deceptive user-info URL QR fixture
│   └── qr-plain-text.png# Valid plain-text payload QR fixture
├── tests/
│   ├── fixtures.js      # RFC 2606 (.example) & RFC 5737/3849 test vectors
│   ├── parser.test.js   # 22 unit tests for urlParser
│   ├── rules.test.js    # 25 unit tests for ruleEngine & verdictEngine
│   ├── qr.test.js       # 24 unit tests for QR decoding, payload classification & safety
│   ├── report.test.js   # 24 unit tests for per-scan reporting and offline exporters
│   └── generatePngFixtures.js # Local PNG generator utility
├── README.md            # Architecture, local launch, and engine documentation
├── SECURITY.md          # Security policy and honest operational limitations
└── .gitignore           # Git ignore exclusions
```

---

## 3. Six Functional UI Sections

1. **Dashboard**:
   - Live session scan counter and verdict breakdown computed from actual scans.
   - Dynamic percentage bars for Suspicious, Review, and Clean findings.
   - Quick-access recent scan list with one-click result reopening.
   - Informative empty states before any scans are performed.

2. **Analyze Link**:
   - URL input with Enter key support, Screen Risk, and Clear actions.
   - Synthetic sample selector with preloaded RFC-reserved attack/benign patterns.
   - Full anatomical breakdown (Scheme, User-Info, Hostname, Port, Path, Query, Fragment).
   - High-contrast visual highlighting for user-info credentials and suspicious hostnames.
   - Overall verdict banner with plain-English summaries and honest next-step guidance.
   - Expandable rule findings with exact structured evidence extraction.

3. **QR Scanner**:
   - **Offline Image Upload & Drag-and-Drop**: Load PNG, JPEG, WebP, GIF, or BMP images directly into an HTML5 Canvas buffer.
   - **Optical Camera Scanning**: Optional live webcam viewfinder using `navigator.mediaDevices.getUserMedia` with on-device frame analysis and track lifecycle termination.
   - **Synthetic Sample Vectors**: Preloaded offline attack/benign QR matrices for testing without external generators.
   - **Dual-Stage Processing**: Decodes inert text first, classifies payload category (Web URL, Dangerous Scheme, Custom Protocol, Plain Text), then selectively routes web links to the 7-rule engine without executing scripts or opening links.

4. **Rule Explorer**:
   - Transparent documentation for all 7 heuristic rules.
   - Displays exact conditions, threat mechanics, false-positive boundaries, and synthetic test examples.
   - Live indicator highlighting rules triggered in the current active analysis.

5. **Test Lab**:
   - Real-time in-browser execution harness connected to the actual 67 test assertions.
   - Displays genuine pass/fail results, test suite tags, and failure details without hardcoded mocks.

6. **Scan History**:
   - Session-only analysis logs maintained entirely in volatile memory.
   - Records scan source (`Direct Input` vs `QR Code` vs `QR Code (Text)`).
   - Does **not** store URLs in `localStorage` or `sessionStorage`.
   - Allows users to reopen historical reports or clear session memory at will.

---

## 3. Transparent Explainable Rules

The screening engine evaluates seven transparent heuristics:

| Rule ID | Rule Name | Trigger Criteria | Severity |
| :--- | :--- | :--- | :--- |
| **R1** | `@-sign / User-Info Credential Trick` | URL authority contains an `@` sign or embedded credentials before the host | `SUSPICIOUS` |
| **R2** | `Dangerous or Non-Web Schemes` | Executable schemes (`javascript:`, `data:`, `file:`, etc.) or unknown custom protocols | `SUSPICIOUS` / `REVIEW` |
| **R3** | `IP Literal with Login Indicators` | Raw IPv4/IPv6 target accompanied by credential/auth keywords | `SUSPICIOUS` / `REVIEW` |
| **R4** | `Punycode & Lookalike Indicators` | Punycode IDN (`xn--`) or leetspeak character substitutions (e.g. `paypa1`) | `SUSPICIOUS` |
| **R5** | `Shortened Link Services` | Known URL shortening domains (`bit.ly`, `tinyurl.com`, etc.) concealing targets | `REVIEW` |
| **R6** | `Deceptive Subdomain Structures` | High-value brand names in subdomains or excessive nesting | `SUSPICIOUS` / `REVIEW` |
| **R7** | `HTTP with Login Indicators` | Unencrypted plaintext HTTP scheme targeting authentication resources | `REVIEW` |

---

## 4. Deterministic Verdict Aggregation

1. If **any** evaluated rule triggers with severity `SUSPICIOUS`, the final verdict is **`SUSPICIOUS`**.
2. Otherwise, if **any** evaluated rule triggers with severity `REVIEW`, the final verdict is **`REVIEW`**.
3. Otherwise, the final verdict is **`NO RULE TRIGGERED`**.

Every finding provides plain-language explanations along with structured evidence keys.

---

## 5. How to Launch & Run Locally

Because the application uses native JavaScript ES Modules (`import`/`export`), modern browsers require pages to be served over standard local HTTP rather than a raw `file://` URI.

### Option A: Using Python built-in server
```bash
python -m http.server 8000
```
Then visit `http://localhost:8000` in your web browser.

### Option B: Using Node.js npx serve / http-server
```bash
npx serve .
```

### Option C: Running the Test Suite via Node CLI
```bash
node js/testRunner.js
```

### Option D: In-Browser Test Execution
Open the web application and click **"Run Engine Test Suite"** to verify all 47 unit test assertions directly within the browser runtime.
