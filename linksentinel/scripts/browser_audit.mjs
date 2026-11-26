import { chromium } from 'playwright';

(async () => {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();

  const consoleLogs = [];
  const errors = [];

  page.on('console', msg => {
    consoleLogs.push(`[${msg.type()}] ${msg.text()}`);
    if (msg.type() === 'error') {
      errors.push(msg.text());
    }
  });

  page.on('pageerror', err => {
    errors.push(`PAGEERROR: ${err.message}\n${err.stack}`);
  });

  console.log('Navigating to http://localhost:8000 ...');
  await page.goto('http://localhost:8000', { waitUntil: 'networkidle' });

  console.log('Page loaded successfully. Title:', await page.title());

  // Test navigation to every view
  const views = [
    'dashboard', 'analyze', 'qr', 'gallery', 'rules',
    'lab', 'history', 'compare', 'intelligence'
  ];

  for (const view of views) {
    console.log(`Clicking nav for view: ${view}`);
    const navBtn = page.locator(`button[data-view="${view}"]`);
    await navBtn.click();
    await page.waitForTimeout(100);
    const isVisible = await page.locator(`#view-${view}`).isVisible();
    console.log(`View #${view} visible: ${isVisible}`);
  }

  // Switch to analyze view and test scanning
  console.log('Testing Analyze Link view...');
  await page.locator('button[data-view="analyze"]').click();
  await page.locator('#url-input').fill('https://paypal.secure-login-verification.example/auth');
  await page.locator('#analyze-btn').click();
  await page.waitForTimeout(200);

  const verdictText = await page.locator('#verdict-badge').innerText();
  console.log('Verdict badge text:', verdictText);

  // Test QR Gallery interaction
  console.log('Testing QR Gallery view and modal...');
  await page.locator('button[data-view="gallery"]').click();
  await page.waitForTimeout(200);
  const firstPayloadBtn = page.locator('.gallery-btn-payload').first();
  if (await firstPayloadBtn.count() > 0) {
    await firstPayloadBtn.click();
    console.log('Clicked first QR payload button. Modal visible:', await page.locator('#gallery-payload-modal').isVisible());
    await page.locator('#modal-payload-close').click();
    console.log('Closed modal. Modal visible:', await page.locator('#gallery-payload-modal').isVisible());
  }

  console.log('Console Errors count:', errors.length);
  if (errors.length > 0) {
    console.log('ERRORS ENCOUNTERED:');
    errors.forEach(e => console.log(' - ', e));
  } else {
    console.log('No console errors encountered!');
  }

  await browser.close();
})();
