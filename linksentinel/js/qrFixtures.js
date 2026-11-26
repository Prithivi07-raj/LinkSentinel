/**
 * qrFixtures.js - Offline Synthetic QR Matrix Fixtures & Generator
 * for NOVA SPIRE — LinkSentinel
 * 
 * Generates synthetic QR RGBA image buffers locally using bundled qrcode-generator
 * without external APIs or network calls.
 */

let qrcodeLib = null;

export async function getQRCodeLib() {
  if (qrcodeLib) return qrcodeLib;
  if (typeof window !== 'undefined' && window.qrcode) {
    qrcodeLib = window.qrcode;
    return qrcodeLib;
  }
  try {
    const mod = await import('./vendor/qrcode.js');
    qrcodeLib = mod.default || mod;
    return qrcodeLib;
  } catch (err) {
    if (typeof require !== 'undefined') {
      try {
        qrcodeLib = require('./vendor/qrcode.js');
        return qrcodeLib;
      } catch (e) {}
    }
  }
  return qrcodeLib;
}

/**
 * Creates raw RGBA pixel data for a synthetic QR code.
 * @param {string} text - Payload to encode
 * @param {Object} options - { scale: 4, margin: 4 }
 * @returns {Promise<{ data: Uint8ClampedArray, width: number, height: number }>}
 */
export async function createSyntheticQrPixels(text, options = {}) {
  const lib = await getQRCodeLib();
  if (!lib) {
    throw new Error('QR generator library (qrcode.js) is not available.');
  }

  const scale = options.scale || 4;
  const margin = options.margin !== undefined ? options.margin : 4;

  // TypeNumber 0 = auto-detect, ErrorCorrectionLevel 'M'
  const qr = lib(0, 'M');
  qr.addData(text);
  qr.make();

  const count = qr.getModuleCount();
  const width = (count + margin * 2) * scale;
  const height = width;
  const data = new Uint8ClampedArray(width * height * 4);

  // Fill with white (255, 255, 255, 255)
  data.fill(255);

  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) {
        for (let dy = 0; dy < scale; dy++) {
          for (let dx = 0; dx < scale; dx++) {
            const px = (margin + c) * scale + dx;
            const py = (margin + r) * scale + dy;
            const idx = (py * width + px) * 4;
            data[idx] = 0;     // R
            data[idx + 1] = 0; // G
            data[idx + 2] = 0; // B
            data[idx + 3] = 255; // A
          }
        }
      }
    }
  }

  return { data, width, height, text };
}

/**
 * Creates an empty or noise pixel buffer (no valid QR code).
 */
export function createNonQrPixels(width = 100, height = 100, noise = false) {
  const data = new Uint8ClampedArray(width * height * 4);
  if (!noise) {
    // Solid gray
    for (let i = 0; i < data.length; i += 4) {
      data[i] = 180;
      data[i + 1] = 180;
      data[i + 2] = 180;
      data[i + 3] = 255;
    }
  } else {
    // Pseudorandom static noise
    for (let i = 0; i < data.length; i += 4) {
      const v = (i * 37 + 13) % 256;
      data[i] = v;
      data[i + 1] = v;
      data[i + 2] = v;
      data[i + 3] = 255;
    }
  }
  return { data, width, height };
}

/**
 * Creates a Data URL (PNG or BMP canvas) in the browser for sample loading.
 */
export async function createSyntheticQrDataUrl(text) {
  if (typeof document === 'undefined') return null;

  const { data, width, height } = await createSyntheticQrPixels(text);
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;

  const ctx = canvas.getContext('2d');
  const imgData = ctx.createImageData(width, height);
  imgData.data.set(data);
  ctx.putImageData(imgData, 0, 0);

  return canvas.toDataURL('image/png');
}
