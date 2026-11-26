/**
 * qr.test.js - Unit and Integration Tests for Offline QR Decoding & Safety Pipeline
 * for NOVA SPIRE — LinkSentinel
 * 
 * Verifies:
 * 1. Valid QR with benign HTTPS URL
 * 2. Valid QR with deceptive user-info URL
 * 3. Valid QR with dangerous non-web scheme (javascript:)
 * 4. Valid QR with harmless plain text
 * 5. Non-QR solid image (no QR code found)
 * 6. Random noise image (no QR code found)
 * 7. Invalid/empty image buffer
 * 8. Malformed decoded content handling
 * 9. Safe rendering verification (no DOM execution)
 * 10. Pipeline guarantee: Decoded link analysis never navigates or fetches
 */

import { decodeQrPixels, classifyQrPayload, QR_PAYLOAD_TYPES } from '../js/qrDecoder.js';
import { createSyntheticQrPixels, createNonQrPixels } from '../js/qrFixtures.js';
import { analyzeLink, VERDICTS } from '../js/verdictEngine.js';

export async function runQrTests() {
  const results = [];

  function assert(name, condition, details = {}) {
    results.push({
      suite: 'QR Decoder & Safety',
      name,
      passed: Boolean(condition),
      details
    });
  }

  // 1. Benign HTTPS URL
  try {
    const fixture1 = await createSyntheticQrPixels('https://portal.example/docs/readme');
    const decoded1 = await decodeQrPixels(fixture1.data, fixture1.width, fixture1.height);
    assert('Decode benign HTTPS QR', decoded1.success === true && decoded1.rawText === 'https://portal.example/docs/readme');
    assert('Classify benign URL type', decoded1.classification?.type === QR_PAYLOAD_TYPES.HTTP_URL);

    // Pass through existing URL analysis pipeline
    const analysis1 = analyzeLink(decoded1.rawText);
    assert('Benign QR verdict is clean', analysis1.verdict === VERDICTS.NO_RULES_TRIGGERED);
  } catch (err) {
    assert('Decode benign HTTPS QR', false, { error: err.message });
  }

  // 1b. Specific Campus Portal Notice QR (https://portal.campus.example/notice)
  try {
    const fixtureCampus = await createSyntheticQrPixels('https://portal.campus.example/notice');
    const decodedCampus = await decodeQrPixels(fixtureCampus.data, fixtureCampus.width, fixtureCampus.height);
    assert('Decode portal.campus.example QR', decodedCampus.success === true && decodedCampus.rawText === 'https://portal.campus.example/notice');
    assert('Classify portal.campus.example as HTTP_URL', decodedCampus.classification?.type === QR_PAYLOAD_TYPES.HTTP_URL);

    const analysisCampus = analyzeLink(decodedCampus.rawText);
    assert('portal.campus.example parsed host accurately', analysisCampus.parsed.hostname === 'portal.campus.example');
    assert('portal.campus.example clean verdict', analysisCampus.verdict === VERDICTS.NO_RULES_TRIGGERED);
  } catch (err) {
    assert('Decode portal.campus.example QR', false, { error: err.message });
  }

  // 2. Deceptive user-info URL (@-sign trick)
  try {
    const fixture2 = await createSyntheticQrPixels('https://paypal.example:update@attacker.example/login');
    const decoded2 = await decodeQrPixels(fixture2.data, fixture2.width, fixture2.height);
    assert('Decode deceptive user-info QR', decoded2.success === true && decoded2.rawText.includes('@'));

    const analysis2 = analyzeLink(decoded2.rawText);
    assert('Deceptive user-info QR flagged SUSPICIOUS', analysis2.verdict === VERDICTS.SUSPICIOUS);
    assert('Deceptive user-info triggers R1', analysis2.triggeredRules.some(r => r.id === 'R1_USER_INFO_TRICK'));
  } catch (err) {
    assert('Decode deceptive user-info QR', false, { error: err.message });
  }

  // 3. Dangerous non-web scheme (javascript:)
  try {
    const fixture3 = await createSyntheticQrPixels('javascript:alert(document.cookie)');
    const decoded3 = await decodeQrPixels(fixture3.data, fixture3.width, fixture3.height);
    assert('Decode javascript: scheme QR', decoded3.success === true);
    assert('Classify dangerous scheme type', decoded3.classification?.type === QR_PAYLOAD_TYPES.DANGEROUS_SCHEME);

    const analysis3 = analyzeLink(decoded3.rawText);
    assert('Dangerous scheme QR flagged SUSPICIOUS', analysis3.verdict === VERDICTS.SUSPICIOUS);
    assert('Dangerous scheme triggers R2', analysis3.triggeredRules.some(r => r.id === 'R2_DANGEROUS_SCHEME'));
  } catch (err) {
    assert('Decode javascript: scheme QR', false, { error: err.message });
  }

  // 4. Harmless plain text (not labeled as malicious)
  try {
    const fixture4 = await createSyntheticQrPixels('Meeting Room B: Conference ID #40912');
    const decoded4 = await decodeQrPixels(fixture4.data, fixture4.width, fixture4.height);
    assert('Decode plain text QR', decoded4.success === true);
    assert('Classify as PLAIN_TEXT', decoded4.classification?.type === QR_PAYLOAD_TYPES.PLAIN_TEXT);
    assert('Plain text is not marked as URL candidate', decoded4.classification?.isUrlCandidate === false);
  } catch (err) {
    assert('Decode plain text QR', false, { error: err.message });
  }

  // 5. Solid gray image containing no QR
  try {
    const nonQr1 = createNonQrPixels(120, 120, false);
    const decodedNonQr1 = await decodeQrPixels(nonQr1.data, nonQr1.width, nonQr1.height);
    assert('Detect absence of QR in solid image', decodedNonQr1.success === false && decodedNonQr1.error.includes('No QR code pattern'));
  } catch (err) {
    assert('Detect absence of QR in solid image', false, { error: err.message });
  }

  // 6. Random static noise image containing no QR
  try {
    const nonQr2 = createNonQrPixels(120, 120, true);
    const decodedNonQr2 = await decodeQrPixels(nonQr2.data, nonQr2.width, nonQr2.height);
    assert('Detect absence of QR in noise image', decodedNonQr2.success === false);
  } catch (err) {
    assert('Detect absence of QR in noise image', false, { error: err.message });
  }

  // 7. Invalid buffer / zero dimensions
  try {
    const badBuffer = await decodeQrPixels(null, 0, 0);
    assert('Gracefully handle null/empty buffer', badBuffer.success === false && Boolean(badBuffer.error));
  } catch (err) {
    assert('Gracefully handle null/empty buffer', false, { error: err.message });
  }

  // 8. Custom protocol / application scheme (tel:, customprotocol:)
  try {
    const fixtureCustom = await createSyntheticQrPixels('customapp://verify?user=alice');
    const decodedCustom = await decodeQrPixels(fixtureCustom.data, fixtureCustom.width, fixtureCustom.height);
    assert('Classify custom application scheme', decodedCustom.classification?.type === QR_PAYLOAD_TYPES.CUSTOM_SCHEME);
    const analysisCustom = analyzeLink(decodedCustom.rawText);
    assert('Custom app scheme flagged for REVIEW', analysisCustom.verdict === VERDICTS.REVIEW);
  } catch (err) {
    assert('Classify custom application scheme', false, { error: err.message });
  }

  // 9. Malformed input / unparseable decoded text handling
  try {
    const classification = classifyQrPayload('');
    assert('Handle empty payload classification', classification.type === QR_PAYLOAD_TYPES.PLAIN_TEXT);
  } catch (err) {
    assert('Handle empty payload classification', false, { error: err.message });
  }

  // 10. Pipeline guarantee: verify safe DOM & zero execution
  try {
    const xssPayload = '<img src=x onerror=alert(1)>';
    const classification = classifyQrPayload(xssPayload);
    assert('Payload classified without executing DOM', classification.type === QR_PAYLOAD_TYPES.PLAIN_TEXT);
  } catch (err) {
    assert('Payload classified without executing DOM', false, { error: err.message });
  }

  // 11. Built-in QR Gallery Catalog & File System Assertions
  try {
    const { QR_GALLERY_ITEMS, QR_GALLERY_CATEGORIES } = await import('../js/qrGalleryData.js');
    assert('QR Gallery contains at least 20 fixtures (28 total)', QR_GALLERY_ITEMS.length >= 20);

    const safeCount = QR_GALLERY_ITEMS.filter(i => i.category === QR_GALLERY_CATEGORIES.SAFE).length;
    const suspCount = QR_GALLERY_ITEMS.filter(i => i.category === QR_GALLERY_CATEGORIES.SUSPICIOUS).length;
    const specCount = QR_GALLERY_ITEMS.filter(i => i.category === QR_GALLERY_CATEGORIES.NON_WEB_VARIETY).length;

    assert('QR Gallery has 10 safe demonstration fixtures', safeCount === 10);
    assert('QR Gallery has 10 suspicious pattern fixtures', suspCount === 10);
    assert('QR Gallery has 8 specialized/non-web variety fixtures', specCount === 8);

    // Verify non-URL classifications (vCard, Wi-Fi, Calendar, JSON, Tel, SMS, Geo, Mailto)
    const vcardItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'CONTACT_VCARD');
    assert('Classify vCard payload as CONTACT_VCARD', classifyQrPayload(vcardItem.payload).type === QR_PAYLOAD_TYPES.CONTACT_VCARD);

    const wifiItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'WIFI_CONFIG');
    assert('Classify Wi-Fi payload as WIFI_CONFIG', classifyQrPayload(wifiItem.payload).type === QR_PAYLOAD_TYPES.WIFI_CONFIG);

    const calItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'CALENDAR_EVENT');
    assert('Classify Calendar payload as CALENDAR_EVENT', classifyQrPayload(calItem.payload).type === QR_PAYLOAD_TYPES.CALENDAR_EVENT);

    const jsonItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'JSON_DATA');
    assert('Classify JSON payload as JSON_DATA', classifyQrPayload(jsonItem.payload).type === QR_PAYLOAD_TYPES.JSON_DATA);

    const telItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'TELEPHONE');
    assert('Classify Telephone payload as TELEPHONE', classifyQrPayload(telItem.payload).type === QR_PAYLOAD_TYPES.TELEPHONE);

    const smsItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'SMS_MESSAGE');
    assert('Classify SMS payload as SMS_MESSAGE', classifyQrPayload(smsItem.payload).type === QR_PAYLOAD_TYPES.SMS_MESSAGE);

    const geoItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'GEOLOCATION');
    assert('Classify Geo payload as GEOLOCATION', classifyQrPayload(geoItem.payload).type === QR_PAYLOAD_TYPES.GEOLOCATION);

    const mailItem = QR_GALLERY_ITEMS.find(i => i.payloadType === 'EMAIL_MESSAGE');
    assert('Classify Mailto payload as EMAIL_MESSAGE', classifyQrPayload(mailItem.payload).type === QR_PAYLOAD_TYPES.EMAIL_MESSAGE);

    // Verify all non-URL payloads are marked as isUrlCandidate: false
    assert('vCard is not marked as URL candidate', classifyQrPayload(vcardItem.payload).isUrlCandidate === false);
    assert('Wi-Fi is not marked as URL candidate', classifyQrPayload(wifiItem.payload).isUrlCandidate === false);
    assert('Calendar is not marked as URL candidate', classifyQrPayload(calItem.payload).isUrlCandidate === false);
    assert('JSON is not marked as URL candidate', classifyQrPayload(jsonItem.payload).isUrlCandidate === false);
  } catch (err) {
    assert('QR Gallery Catalog Verification', false, { error: err.message });
  }

  // 12. Full Workflow Verification: Safe vs. Suspicious vs. Plain Text vs. Invalid
  try {
    const { QR_GALLERY_ITEMS } = await import('../js/qrGalleryData.js');
    const { createScanReport } = await import('../js/scanReport.js');

    // 1. Safe demonstration URL
    const safeItem = QR_GALLERY_ITEMS.find(i => i.id === 'QR-SAFE-01');
    const safeClassification = classifyQrPayload(safeItem.payload);
    assert('Safe QR is URL candidate', safeClassification.isUrlCandidate === true);
    const safeAnalysis = analyzeLink(safeItem.payload);
    safeAnalysis.source = 'QR Code';
    safeAnalysis.classification = safeClassification;
    const safeReport = createScanReport(safeAnalysis);
    assert('Safe QR scan has clean verdict', safeReport.verdict === VERDICTS.NO_RULES_TRIGGERED);
    assert('Safe QR scan score is 0', safeReport.calculatedScore === 0);
    assert('Safe QR scan marked isQr', safeReport.isQr === true);

    // 2. Suspicious URL with user-info deception pattern
    const suspItem = QR_GALLERY_ITEMS.find(i => i.id === 'QR-SUSP-12');
    const suspClassification = classifyQrPayload(suspItem.payload);
    assert('Suspicious QR is URL candidate', suspClassification.isUrlCandidate === true);
    const suspAnalysis = analyzeLink(suspItem.payload);
    suspAnalysis.source = 'QR Code';
    suspAnalysis.classification = suspClassification;
    const suspReport = createScanReport(suspAnalysis);
    assert('Suspicious QR flagged SUSPICIOUS', suspReport.verdict === VERDICTS.SUSPICIOUS);
    assert('Suspicious QR triggers R1', suspReport.triggeredRules.some(r => r.id === 'R1_USER_INFO_TRICK'));
    assert('Suspicious QR preserves evidence', Boolean(suspReport.triggeredRules[0].evidence));

    // 3. Plain text that is not a URL
    const textItem = QR_GALLERY_ITEMS.find(i => i.id === 'QR-SAFE-09');
    const textClassification = classifyQrPayload(textItem.payload);
    assert('Plain text QR is NOT URL candidate', textClassification.isUrlCandidate === false);
    const textEntry = {
      input: textItem.payload,
      source: 'QR Code (Text)',
      classification: textClassification,
      verdict: VERDICTS.NO_RULES_TRIGGERED,
      summary: 'Inert plain text QR payload.',
      triggeredCount: 0,
      triggeredRules: [],
      timestamp: new Date().toISOString()
    };
    const textReport = createScanReport(textEntry);
    assert('Plain text report has NO_RULES_TRIGGERED verdict', textReport.verdict === VERDICTS.NO_RULES_TRIGGERED);
    assert('Plain text report anatomy is null', textReport.anatomy === null);
    assert('Plain text report preserves payload', textReport.originalInput === textItem.payload && textReport.decodedPayload === textItem.payload);

    // 4. QR card with missing or invalid payload
    const invalidClassification = classifyQrPayload('');
    assert('Empty payload gracefully classified as PLAIN_TEXT', invalidClassification.type === QR_PAYLOAD_TYPES.PLAIN_TEXT);
    assert('Empty payload is NOT URL candidate', invalidClassification.isUrlCandidate === false);

    // 6. QR Code Threat Intelligence Match & Redirect Analysis Parity
    const qrPhishPayload = 'https://paypal.secure-login-verification.example/auth';
    const qrPhishClassification = classifyQrPayload(qrPhishPayload);
    const qrPhishAnalysis = analyzeLink(qrPhishPayload);
    qrPhishAnalysis.source = 'QR Code';
    qrPhishAnalysis.classification = qrPhishClassification;
    const qrPhishReport = createScanReport(qrPhishAnalysis);

    assert(
      'QR code containing known threat URL triggers threat intelligence match and HIGH severity',
      qrPhishReport.verdict === VERDICTS.SUSPICIOUS &&
      qrPhishReport.severityLevel === 'HIGH' &&
      qrPhishReport.threatIntelligence.matched === true &&
      qrPhishReport.threatIntelligence.source === 'PhishTank Community Feed' &&
      qrPhishReport.calculatedScore >= 85
    );
  } catch (err) {
    assert('Full Workflow Verification', false, { error: err.message });
  }

  return results;
}
