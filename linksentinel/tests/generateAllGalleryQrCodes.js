/**
 * generateAllGalleryQrCodes.js - Generates all 28 real PNG QR code image files locally
 * into static/assets/qr-gallery/ using bundled qrcode.js and pure Node.js (zlib + Buffer).
 * 100% offline, zero network requests, zero npm installations.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const qrcode = require('../js/vendor/qrcode.js');
const jsQR = require('../js/vendor/jsQR.js');

function createPngBuffer(width, height, rgbaBuffer) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(width, 0);
  ihdrData.writeUInt32BE(height, 4);
  ihdrData[8] = 8;
  ihdrData[9] = 6;
  ihdrData[10] = 0;
  ihdrData[11] = 0;
  ihdrData[12] = 0;

  const ihdrChunk = createChunk('IHDR', ihdrData);

  const rowBytes = width * 4;
  const rawScanlines = Buffer.alloc(height * (rowBytes + 1));

  for (let y = 0; y < height; y++) {
    const rowOffset = y * (rowBytes + 1);
    rawScanlines[rowOffset] = 0;
    const srcOffset = y * rowBytes;
    rgbaBuffer.copy(rawScanlines, rowOffset + 1, srcOffset, srcOffset + rowBytes);
  }

  const compressed = zlib.deflateSync(rawScanlines);
  const idatChunk = createChunk('IDAT', compressed);
  const iendChunk = createChunk('IEND', Buffer.alloc(0));

  return Buffer.concat([signature, ihdrChunk, idatChunk, iendChunk]);
}

function createChunk(type, data) {
  const length = data.length;
  const chunk = Buffer.alloc(length + 12);
  chunk.writeUInt32BE(length, 0);
  chunk.write(type, 4, 4, 'ascii');
  data.copy(chunk, 8);

  const crc = crc32(chunk.subarray(4, length + 8));
  chunk.writeInt32BE(crc, length + 8);
  return chunk;
}

let crcTable = null;
function getCrcTable() {
  if (crcTable) return crcTable;
  crcTable = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      if (c & 1) {
        c = 0xedb88320 ^ (c >>> 1);
      } else {
        c = c >>> 1;
      }
    }
    crcTable[n] = c;
  }
  return crcTable;
}

function crc32(buf) {
  const table = getCrcTable();
  let c = -1;
  for (let i = 0; i < buf.length; i++) {
    c = table[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return c ^ -1;
}

function generateQrRgba(text, scale = 8, margin = 4) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();

  const count = qr.getModuleCount();
  const width = (count + margin * 2) * scale;
  const height = width;
  const rgbaBuffer = Buffer.alloc(width * height * 4);

  rgbaBuffer.fill(255);

  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) {
        for (let dy = 0; dy < scale; dy++) {
          for (let dx = 0; dx < scale; dx++) {
            const px = (margin + c) * scale + dx;
            const py = (margin + r) * scale + dy;
            const idx = (py * width + px) * 4;
            rgbaBuffer[idx] = 0;
            rgbaBuffer[idx + 1] = 0;
            rgbaBuffer[idx + 2] = 0;
            rgbaBuffer[idx + 3] = 255;
          }
        }
      }
    }
  }

  return { width, height, rgbaBuffer };
}

function generateCorruptedNoise(width = 240, height = 240) {
  const rgbaBuffer = Buffer.alloc(width * height * 4);
  for (let i = 0; i < rgbaBuffer.length; i += 4) {
    const v = (i * 47 + 29) % 256;
    rgbaBuffer[i] = v;
    rgbaBuffer[i + 1] = v;
    rgbaBuffer[i + 2] = v;
    rgbaBuffer[i + 3] = 255;
  }
  return { width, height, rgbaBuffer };
}

// Read definitions from qrGalleryData.js
const galleryDataFilePath = path.resolve(__dirname, '../js/qrGalleryData.js');
const fileContent = fs.readFileSync(galleryDataFilePath, 'utf8');

// Match all item blocks
const itemMatches = [...fileContent.matchAll(/id:\s*'([^']+)'[\s\S]*?filename:\s*'([^']+)'[\s\S]*?payload:\s*('([^'\\]*(?:\\.[^'\\]*)*)'|`([^`\\]*(?:\\.[^`\\]*)*)`)([\s\S]*?description:\s*'([^']+)')/g)];

const outDir = path.resolve(__dirname, '../static/assets/qr-gallery');
if (!fs.existsSync(outDir)) {
  fs.mkdirSync(outDir, { recursive: true });
}

console.log('Generating QR Gallery PNG files locally in:', outDir);

let successCount = 0;
let failCount = 0;

// Import QR items
import('../js/qrGalleryData.js').then(mod => {
  const items = mod.QR_GALLERY_ITEMS;
  console.log(`Processing ${items.length} gallery items...`);

  for (const item of items) {
    const outPath = path.join(outDir, item.filename);

    if (item.isDeliberatelyInvalid) {
      const { width, height, rgbaBuffer } = generateCorruptedNoise(240, 240);
      const pngBuf = createPngBuffer(width, height, rgbaBuffer);
      fs.writeFileSync(outPath, pngBuf);
      console.log(`[GENERATED] (Invalid Noise Test) ${item.filename} -> ${pngBuf.length} bytes`);
      successCount++;
      continue;
    }

    const { width, height, rgbaBuffer } = generateQrRgba(item.payload, 8, 4);
    const pngBuf = createPngBuffer(width, height, rgbaBuffer);
    fs.writeFileSync(outPath, pngBuf);

    // Verify roundtrip with jsQR
    const decoded = jsQR(new Uint8ClampedArray(rgbaBuffer), width, height);
    if (decoded && decoded.data === item.payload) {
      console.log(`[VERIFIED] ${item.id} -> ${item.filename} (${width}x${height}px) EXACT MATCH`);
      successCount++;
    } else {
      console.error(`[FAIL] ${item.id} -> Roundtrip mismatch! Expected: ${item.payload}, Got: ${decoded?.data}`);
      failCount++;
    }
  }

  console.log(`\n====================================================`);
  console.log(`Finished: ${successCount} generated successfully, ${failCount} failures.`);
  console.log(`====================================================\n`);

  if (failCount > 0) {
    process.exit(1);
  } else {
    process.exit(0);
  }
}).catch(err => {
  console.error('Failed to import qrGalleryData.js:', err);
  process.exit(1);
});
