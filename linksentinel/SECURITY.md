# Security Policy & Operational Limitations

## Threat Model & Principles

**NOVA SPIRE — LinkSentinel** is built for client-side, explainable, zero-network link pre-screening. It operates under strict security and privacy guidelines:

1. **Air-Gapped Privacy**: Never dispatches outbound network queries, DNS lookups, or API pings to third parties or analyzed targets. Analyzed strings remain exclusively inside the local memory buffer.
2. **Safe DOM Isolation**: All rendered elements strictly utilize safe DOM APIs (`textContent`, `createElement`, `setAttribute`). **Never** evaluates user strings with `eval()`, `new Function()`, or dynamic `innerHTML`.
3. **Execution Prevention**: The application inspects links as plain text strings and never follows, navigates to, or prefetches destination addresses.
4. **QR Payload Safety & Separation**: Decoded QR payloads are separated into raw text and classified by semantic type (`HTTP_URL`, `DANGEROUS_SCHEME`, `CUSTOM_SCHEME`, `PLAIN_TEXT`). Non-URL plain text is safely presented without executing or falsely flagging as malicious.
5. **Camera Privacy**: Camera access operates purely on-device via `getUserMedia`. No frames, video streams, or image buffers are uploaded, cached to persistent storage, or sent across any network. Camera tracks are actively stopped when scanning concludes or the user navigates away.

---

## Honest Limitations

LinkSentinel is a heuristic structural pre-screener, not an active malware sandbox. Users and evaluators must be aware of the following architectural boundaries:

1. **No Live Redirection Expansion**:
   - Because the system operates completely offline without network egress, URL shortening services (e.g. `bit.ly`) cannot be expanded to their final destination. The engine safely flags them with `REVIEW` instead of guessing the redirect target.

2. **No Dynamic Content or DOM Payloads Inspection**:
   - LinkSentinel inspects URL syntax, authority headers, schemes, and parameters. It cannot inspect the HTML body, JavaScript files, or SSL/TLS certificate chains of target websites.

3. **QR Optical & Physical Limitations**:
   - Heavily obscured, torn, or severely skewed physical QR codes may fail to localize in software without multi-angle post-processing.
   - Images containing multiple QR codes: The standard single-locator decoder extracts the primary candidate localized in the viewport.

4. **Camera Permissions & Protocol**:
   - Operating in a web browser requires `localhost` or `HTTPS` for optical camera device access under browser security policies, even though the application engine itself operates completely offline.

3. **Domain Classification Boundaries**:
   - Brand lookalike rules (R4/R6) rely on offline target lists and heuristic patterns. Obscure newly registered domains targeting non-indexed brands without structural anomalies will result in `NO RULE TRIGGERED`.

4. **Zero-Day Phishing without Obfuscation**:
   - A newly created phishing page hosted on a clean root domain over HTTPS without obvious homoglyphs, subdomains, or credentials cannot be flagged by purely static structural heuristics alone.

---

## Vulnerability Reporting

If you identify a parser bypass, Regular Expression Denial of Service (ReDoS) vulnerability, or DOM injection vector, please document the minimal reproduction payload using RFC-reserved domains (`.example`, `192.0.2.0/24`) and submit an issue in this repository.
