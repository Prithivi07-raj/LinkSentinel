/**
 * qrDecoder.js - Robust Offline QR Code Decoding and Payload Classification
 * for NOVA SPIRE — LinkSentinel
 * 
 * Works 100% offline:
 * - Uses bundled jsQR library (`js/vendor/jsQR.js`)
 * - Accepts ImageData or raw RGBA pixel arrays with dimensions
 * - Classifies extracted payloads into semantic categories (URL, TEXT, SCHEME_VECTOR, etc.)
 * - Never executes, evaluates, or fetches decoded content
 */

// Universal import / global resolver for jsQR
let jsQRInstance = null;

if (typeof window !== 'undefined' && window.jsQR) {
  jsQRInstance = window.jsQR;
} else if (typeof globalThis !== 'undefined' && globalThis.jsQR) {
  jsQRInstance = globalThis.jsQR;
}

/**
 * Ensures jsQR is loaded or resolves it in Node environment.
 */
export async function getJsQR() {
  if (jsQRInstance) return jsQRInstance;

  if (typeof window !== 'undefined' && window.jsQR) {
    jsQRInstance = window.jsQR;
    return jsQRInstance;
  }

  // Fallback for Node.js test environment or dynamic module
  try {
    const mod = await import('./vendor/jsQR.js');
    jsQRInstance = mod.default || mod;
    return jsQRInstance;
  } catch (err) {
    // Try CommonJS require if available in Node
    if (typeof require !== 'undefined') {
      try {
        jsQRInstance = require('./vendor/jsQR.js');
        return jsQRInstance;
      } catch (e) {
        // Fallback handled below
      }
    }
  }

  return jsQRInstance;
}

/**
 * Semantic payload types for decoded QR contents.
 */
export const QR_PAYLOAD_TYPES = {
  HTTP_URL: 'HTTP_URL',
  DANGEROUS_SCHEME: 'DANGEROUS_SCHEME',
  CUSTOM_SCHEME: 'CUSTOM_SCHEME',
  PLAIN_TEXT: 'PLAIN_TEXT',
  MALFORMED_URL: 'MALFORMED_URL',
  CONTACT_VCARD: 'CONTACT_VCARD',
  WIFI_CONFIG: 'WIFI_CONFIG',
  EMAIL_MESSAGE: 'EMAIL_MESSAGE',
  TELEPHONE: 'TELEPHONE',
  SMS_MESSAGE: 'SMS_MESSAGE',
  GEOLOCATION: 'GEOLOCATION',
  CALENDAR_EVENT: 'CALENDAR_EVENT',
  JSON_DATA: 'JSON_DATA'
};

/**
 * Classifies raw decoded string into a semantic payload type.
 * @param {string} rawText 
 * @returns {Object} Payload classification
 */
export function classifyQrPayload(rawText) {
  const text = typeof rawText === 'string' ? rawText.trim() : String(rawText || '').trim();

  if (!text) {
    return {
      type: QR_PAYLOAD_TYPES.PLAIN_TEXT,
      label: 'Empty Content',
      isUrlCandidate: false,
      scheme: null,
      notes: 'Decoded QR payload contains no textual characters.'
    };
  }

  const upper = text.toUpperCase();

  // 1. Contact Card (vCard / MeCard)
  if (upper.startsWith('BEGIN:VCARD') || upper.startsWith('MECARD:')) {
    return {
      type: QR_PAYLOAD_TYPES.CONTACT_VCARD,
      label: 'vCard Contact Information',
      isUrlCandidate: false,
      scheme: 'vcard',
      notes: 'Structured contact card (vCard/MeCard). Inert contact metadata, not a web URL.'
    };
  }

  // 2. Wi-Fi Configuration Network Credentials
  if (upper.startsWith('WIFI:')) {
    return {
      type: QR_PAYLOAD_TYPES.WIFI_CONFIG,
      label: 'Wi-Fi Network Configuration',
      isUrlCandidate: false,
      scheme: 'wifi',
      notes: 'Wi-Fi access point configuration payload. Inert network parameters, not a web link.'
    };
  }

  // 3. Calendar Event (iCalendar / vEvent)
  if (upper.startsWith('BEGIN:VEVENT') || upper.startsWith('BEGIN:VCALENDAR')) {
    return {
      type: QR_PAYLOAD_TYPES.CALENDAR_EVENT,
      label: 'Calendar Event (iCal)',
      isUrlCandidate: false,
      scheme: 'ical',
      notes: 'Structured calendar entry (iCalendar/vEvent). Inert date/time metadata, not a web link.'
    };
  }

  // 4. JSON Text Payload
  if ((text.startsWith('{') && text.endsWith('}')) || (text.startsWith('[') && text.endsWith(']'))) {
    try {
      JSON.parse(text);
      return {
        type: QR_PAYLOAD_TYPES.JSON_DATA,
        label: 'Structured JSON Payload',
        isUrlCandidate: false,
        scheme: 'json',
        notes: 'Inert structured JSON object/array. Handled as data payload without execution.'
      };
    } catch (e) {
      // Fall through if not valid JSON
    }
  }

  // Scheme pattern check
  const schemeMatch = text.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();

    if (scheme === 'http' || scheme === 'https') {
      return {
        type: QR_PAYLOAD_TYPES.HTTP_URL,
        label: 'Web URL (HTTP/HTTPS)',
        isUrlCandidate: true,
        scheme,
        notes: 'Payload is a standard web URL. Ready for structural rule screening.'
      };
    }

    if (scheme === 'mailto') {
      return {
        type: QR_PAYLOAD_TYPES.EMAIL_MESSAGE,
        label: 'Email Dispatch (mailto:)',
        isUrlCandidate: false,
        scheme,
        notes: 'Mailto URI pointing to an email destination. Inert message dispatch instruction.'
      };
    }

    if (scheme === 'tel') {
      return {
        type: QR_PAYLOAD_TYPES.TELEPHONE,
        label: 'Telephone Number (tel:)',
        isUrlCandidate: false,
        scheme,
        notes: 'Telephone dial URI. Handled safely without executing device dialer actions.'
      };
    }

    if (scheme === 'sms' || scheme === 'smsto' || scheme === 'mms') {
      return {
        type: QR_PAYLOAD_TYPES.SMS_MESSAGE,
        label: 'SMS Message (sms:)',
        isUrlCandidate: false,
        scheme,
        notes: 'SMS/MMS messaging payload. Handled safely without initiating message transport.'
      };
    }

    if (scheme === 'geo') {
      return {
        type: QR_PAYLOAD_TYPES.GEOLOCATION,
        label: 'Geographic Coordinates (geo:)',
        isUrlCandidate: false,
        scheme,
        notes: 'Geographic location coordinate payload (latitude, longitude).'
      };
    }

    const dangerous = ['javascript', 'data', 'vbscript', 'file', 'blob', 'about'];
    if (dangerous.includes(scheme)) {
      return {
        type: QR_PAYLOAD_TYPES.DANGEROUS_SCHEME,
        label: `Executable / Script Scheme (${scheme}:)`,
        isUrlCandidate: true,
        scheme,
        notes: `High-risk scheme (${scheme}:) designed to execute code or access local files when triggered.`
      };
    }

    return {
      type: QR_PAYLOAD_TYPES.CUSTOM_SCHEME,
      label: `Custom Protocol / App Scheme (${scheme}:)`,
      isUrlCandidate: true,
      scheme,
      notes: `Uncommon application scheme (${scheme}:). May invoke external native handlers or intents.`
    };
  }

  // Protocol-relative URL or host-like string (e.g. example.com/path)
  if (text.startsWith('//') || /^[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+([/?#]|$)/.test(text)) {
    return {
      type: QR_PAYLOAD_TYPES.HTTP_URL,
      label: 'Scheme-less Web Target',
      isUrlCandidate: true,
      scheme: 'http (inferred)',
      notes: 'Target lacks an explicit scheme prefix but resembles a web destination.'
    };
  }

  return {
    type: QR_PAYLOAD_TYPES.PLAIN_TEXT,
    label: 'Plain Informational Text',
    isUrlCandidate: false,
    scheme: null,
    notes: 'Inert text payload (e.g., note, message, or offline identifier). Not a clickable URL.'
  };
}

/**
 * Analyzes QR shape, geometry, orientation, and distortion from jsQR corner coordinates.
 * @param {Object} location - jsQR location object with topLeftCorner, topRightCorner, etc.
 * @param {number} imageWidth - Source image width
 * @param {number} imageHeight - Source image height
 * @returns {Object} Detailed geometric analysis
 */
export function analyzeQrGeometry(location, imageWidth, imageHeight) {
  if (!location) {
    return {
      hasGeometry: false,
      shape: 'Unknown / Undetected',
      rotationDegrees: 0,
      aspectRatio: 1,
      perspectiveDistortion: 'None',
      coveragePercent: 0,
      explanation: 'No localized QR geometry available.'
    };
  }

  const { topLeftCorner: tl, topRightCorner: tr, bottomRightCorner: br, bottomLeftCorner: bl } = location;

  // Calculate Euclidean distances
  const dist = (p1, p2) => Math.sqrt(Math.pow(p2.x - p1.x, 2) + Math.pow(p2.y - p1.y, 2));
  
  const topWidth = dist(tl, tr);
  const bottomWidth = dist(bl, br);
  const leftHeight = dist(tl, bl);
  const rightHeight = dist(tr, br);

  const avgWidth = (topWidth + bottomWidth) / 2;
  const avgHeight = (leftHeight + rightHeight) / 2;
  const aspectRatio = avgHeight > 0 ? Number((avgWidth / avgHeight).toFixed(2)) : 1;

  // Estimate rotation angle from top edge
  const deltaX = tr.x - tl.x;
  const deltaY = tr.y - tl.y;
  let angleRad = Math.atan2(deltaY, deltaX);
  let angleDeg = Math.round((angleRad * 180) / Math.PI);
  if (angleDeg < 0) angleDeg += 360;

  // Measure perspective distortion / skew
  const widthRatio = Math.max(topWidth, bottomWidth) / (Math.min(topWidth, bottomWidth) || 1);
  const heightRatio = Math.max(leftHeight, rightHeight) / (Math.min(leftHeight, rightHeight) || 1);
  const maxSkew = Math.max(widthRatio, heightRatio);

  let perspectiveDistortion = 'Minimal / Orthogonal';
  if (maxSkew > 1.25) {
    perspectiveDistortion = 'Significant Skew / Perspective Angle';
  } else if (maxSkew > 1.1) {
    perspectiveDistortion = 'Moderate Perspective Offset';
  }

  // Coverage percentage of total image area
  const approxQrArea = avgWidth * avgHeight;
  const totalImgArea = (imageWidth && imageHeight) ? imageWidth * imageHeight : 1;
  const coveragePercent = Math.min(100, Math.round((approxQrArea / totalImgArea) * 100));

  // Determine shape description
  let shapeDescription = 'Standard Square Matrix';
  if (angleDeg >= 30 && angleDeg <= 60) {
    shapeDescription = `Rotated Diamond (${angleDeg}° angle)`;
  } else if (angleDeg > 15) {
    shapeDescription = `Rotated Matrix (${angleDeg}° orientation)`;
  } else if (perspectiveDistortion.includes('Significant')) {
    shapeDescription = 'Trapezoidal / Perspective-Distorted Matrix';
  }

  return {
    hasGeometry: true,
    shape: shapeDescription,
    rotationDegrees: angleDeg,
    aspectRatio,
    perspectiveDistortion,
    coveragePercent,
    dimensions: {
      averageWidthPx: Math.round(avgWidth),
      averageHeightPx: Math.round(avgHeight)
    },
    corners: {
      topLeft: { x: Math.round(tl.x), y: Math.round(tl.y) },
      topRight: { x: Math.round(tr.x), y: Math.round(tr.y) },
      bottomRight: { x: Math.round(br.x), y: Math.round(br.y) },
      bottomLeft: { x: Math.round(bl.x), y: Math.round(bl.y) }
    },
    explanation: `QR code detected at ${angleDeg}° rotation with ${aspectRatio} aspect ratio. Geometry: ${perspectiveDistortion} occupying approximately ${coveragePercent}% of sensor frame.`
  };
}

/**
 * Decodes raw RGBA pixel data using jsQR.
 * @param {Uint8ClampedArray} rgbaData - Pixel array (4 bytes per pixel: R, G, B, A)
 * @param {number} width - Image width
 * @param {number} height - Image height
 * @returns {Promise<Object>} Decoding result
 */
export async function decodeQrPixels(rgbaData, width, height) {
  const result = {
    success: false,
    rawText: null,
    classification: null,
    location: null,
    geometry: null,
    error: null
  };

  if (!rgbaData || width <= 0 || height <= 0) {
    result.error = 'Invalid image buffer dimensions or missing pixel data.';
    return result;
  }

  const jsQR = await getJsQR();
  if (!jsQR) {
    result.error = 'Offline QR decoder (jsQR) is not initialized or unavailable.';
    return result;
  }

  try {
    const code = jsQR(rgbaData, width, height, {
      inversionAttempts: 'attemptBoth'
    });

    if (code && typeof code.data === 'string') {
      result.success = true;
      result.rawText = code.data;
      result.classification = classifyQrPayload(code.data);
      result.location = code.location || null;
      result.geometry = analyzeQrGeometry(code.location, width, height);
    } else {
      result.error = 'No QR code pattern detected in the provided image. Finder patterns may be obscured, out of focus, or contrast insufficient.';
    }
  } catch (err) {
    result.error = `QR decoding failure: ${err.message || 'Unknown processing error'}`;
  }

  return result;
}

/**
 * Decodes an HTMLImageElement, HTMLCanvasElement, or ImageBitmap using browser Canvas.
 * @param {HTMLImageElement|HTMLCanvasElement|ImageBitmap} imageSource 
 * @returns {Promise<Object>}
 */
export async function decodeQrFromImageElement(imageSource) {
  if (typeof document === 'undefined') {
    return {
      success: false,
      rawText: null,
      classification: null,
      error: 'DOM Canvas decoding is only available in browser environments.'
    };
  }

  try {
    const canvas = document.createElement('canvas');
    const width = imageSource.naturalWidth || imageSource.videoWidth || imageSource.width;
    const height = imageSource.naturalHeight || imageSource.videoHeight || imageSource.height;

    if (!width || !height || width <= 0 || height <= 0) {
      return {
        success: false,
        rawText: null,
        classification: null,
        error: 'Image has invalid or zero dimensions.'
      };
    }

    canvas.width = width;
    canvas.height = height;

    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) {
      return {
        success: false,
        rawText: null,
        classification: null,
        error: 'Unable to acquire 2D canvas rendering context.'
      };
    }

    ctx.drawImage(imageSource, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);

    return await decodeQrPixels(imageData.data, width, height);
  } catch (err) {
    return {
      success: false,
      rawText: null,
      classification: null,
      error: `Failed to render image to canvas: ${err.message || 'Security or memory error'}`
    };
  }
}
