/**
 * generatePngFixtures.js - Generates real PNG QR code image files locally
 * using bundled qrcode.js and pure Node.js (zlib + Buffer) without external dependencies.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const qrcode = require('../js/vendor/qrcode.js');
const jsQR = require('../js/vendor/jsQR.js');

/**
 * Encodes RGBA pixel buffer into a valid PNG binary buffer.
 * Implements PNG standard specification: Signature, IHDR, IDAT (zlib deflate), IEND.
 */
function createPngBuffer(width, height, rgbaBuffer) {
  // 1. PNG Signature (8 bytes)
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  // 2. IHDR Chunk (13 bytes)
  // Width (4), Height (4), Bit depth (1), Color type 6 (RGBA), Compression (0), Filter (0), Interlace (0)
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(width, 0);
  ihdrData.writeUInt32BE(height, 4);
  ihdrData[8] = 8; // 8 bits per channel
  ihdrData[9] = 6; // color type 6: RGBA
  ihdrData[10] = 0; // default compression
  ihdrData[11] = 0; // default filter
  ihdrData[12] = 0; // no interlace

  const ihdrChunk = createChunk('IHDR', ihdrData);

  // 3. Raw image scanlines with filter byte 0 (None) at the start of each row
  const rowBytes = width * 4;
  const rawScanlines = Buffer.alloc(height * (rowBytes + 1));

  for (let y = 0; y < height; y++) {
    const rowOffset = y * (rowBytes + 1);
    rawScanlines[rowOffset] = 0; // Filter byte 0 (None)
    const srcOffset = y * rowBytes;
    rgbaBuffer.copy(rawScanlines, rowOffset + 1, srcOffset, srcOffset + rowBytes);
  }

  // 4. Compress IDAT with zlib deflate
  const compressed = zlib.deflateSync(rawScanlines);
  const idatChunk = createChunk('IDAT', compressed);

  // 5. IEND Chunk
  const iendChunk = createChunk('IEND', Buffer.alloc(0));

  return Buffer.concat([signature, ihdrChunk, idatChunk, iendChunk]);
}

/**
 * Creates a standard PNG chunk with 4-byte Length, 4-byte Type, Data, and 4-byte CRC32.
 */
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

// Standard PNG CRC32 table & function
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

/**
 * Generates RGBA buffer for text payload using bundled qrcode.js.
 */
function generateQrRgba(text, scale = 8, margin = 4) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();

  const count = qr.getModuleCount();
  const width = (count + margin * 2) * scale;
  const height = width;
  const rgbaBuffer = Buffer.alloc(width * height * 4);

  // Fill with pure white background (255, 255, 255, 255)
  rgbaBuffer.fill(255);

  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) {
        for (let dy = 0; dy < scale; dy++) {
          for (let dx = 0; dx < scale; dx++) {
            const px = (margin + c) * scale + dx;
            const py = (margin + r) * scale + dy;
            const idx = (py * width + px) * 4;
            rgbaBuffer[idx] = 0;       // R
            rgbaBuffer[idx + 1] = 0;   // G
            rgbaBuffer[idx + 2] = 0;   // B
            rgbaBuffer[idx + 3] = 255; // A
          }
        }
      }
    }
  }

  return { width, height, rgbaBuffer };
}

// Target Fixture Definitions
const FIXTURES_TO_GENERATE = [
  {
    filename: 'qr-benign.png',
    payload: 'https://portal.campus.example/notice'
  },
  {
    filename: 'qr-userinfo-test.png',
    payload: 'https://campus.example@other.example/login'
  },
  {
    filename: 'qr-plain-text.png',
    payload: 'NOVA SPIRE OFFLINE QR TEST'
  }
];

const targetDir = path.resolve(__dirname, '../test-assets/qr');
if (!fs.existsSync(targetDir)) {
  fs.mkdirSync(targetDir, { recursive: true });
}

console.log('====================================================');
console.log('Generating Local QR PNG Fixtures (100% Offline)');
console.log('Target Directory:', targetDir);
console.log('====================================================\n');

let allSuccess = true;

for (const fix of FIXTURES_TO_GENERATE) {
  const { width, height, rgbaBuffer } = generateQrRgba(fix.payload, 8, 4);
  const pngBuffer = createPngBuffer(width, height, rgbaBuffer);
  const filePath = path.join(targetDir, fix.filename);

  fs.writeFileSync(filePath, pngBuffer);
  console.log(`[GENERATED] ${fix.filename}`);
  console.log(`  - File Path: ${filePath}`);
  console.log(`  - Dimensions: ${width}x${height} px | Size: ${pngBuffer.length} bytes`);
  console.log(`  - Encoded Payload: "${fix.payload}"`);

  // Immediate roundtrip verification with jsQR decoder
  const decoded = jsQR(new Uint8ClampedArray(rgbaBuffer), width, height);
  if (decoded && decoded.data === fix.payload) {
    console.log(`  - Decoder Roundtrip: ✓ EXACT MATCH ("${decoded.data}")\n`);
  } else {
    console.error(`  - Decoder Roundtrip: ✗ FAILED! Expected: "${fix.payload}", Got: "${decoded?.data}"\n`);
    allSuccess = false;
  }
}

if (allSuccess) {
  console.log('All 3 local QR PNG files successfully created and decoded with jsQR!');
  process.exit(0);
} else {
  console.error('One or more fixtures failed roundtrip decoding.');
  process.exit(1);
}
