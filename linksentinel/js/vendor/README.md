# Vendor Dependencies Provenance & Licenses

This project bundles third-party dependencies strictly offline to ensure zero network requests, zero CDNs, and complete air-gapped operability.

## 1. jsQR (QR Code Decoder)
- **File**: `js/vendor/jsQR.js`
- **Version**: 1.4.0
- **Upstream Source**: https://github.com/cozmo/jsQR (npm: `jsqr`)
- **License**: Apache License 2.0 (Full text preserved in `js/vendor/LICENSE-jsQR.txt`)
- **Author**: Cosmo Wolfe
- **Purpose**: Pure JavaScript QR code locator, extractor, and decoder. Reads raw RGBA pixel arrays (`Uint8ClampedArray`) from HTML5 Canvas to extract QR payloads without any DOM or network side-effects.

## 2. qrcode-generator (Synthetic Test Fixture & Offline Sample Generator)
- **File**: `js/vendor/qrcode.js`
- **Version**: 2.0.4
- **Upstream Source**: https://github.com/kazuhikoarase/qrcode-generator (npm: `qrcode-generator`)
- **License**: MIT License
- **Author**: Kazuhiko Arase
- **Purpose**: Generates offline synthetic QR matrix data for local unit testing and quick-scan sample loading without calling external QR generation APIs.
