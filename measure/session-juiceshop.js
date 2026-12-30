// One automated session of normal use: browse, search, register, sign in, fill a basket.
const { chromium } = require('playwright');
(async () => {
  const base = process.env.BASE, browser = await chromium.launch(), page = await browser.newPage();
  page.setDefaultTimeout(20000);
  let requests = 0; page.on('request', () => requests++);
  const go = async path => { await page.goto(base + path); await page.waitForTimeout(1200); };
  await go('/#/');
  for (const name of [/Close Welcome Banner/i, /dismiss cookie message/i])
    await page.getByRole('button', { name }).click({ timeout: 5000 }).catch(() => {});
  await go('/#/search?q=apple');
  const email = `shopper${Date.now()}@lab.invalid`, password = 'Lab-only-passw0rd!';
  await go('/#/register');
  await page.locator('#emailControl').fill(email);
  await page.locator('#passwordControl').fill(password);
  await page.locator('#repeatPasswordControl').fill(password);
  await page.locator('#securityQuestionControl').click();
  await page.locator('mat-option').first().click();
  await page.locator('#securityAnswerControl').fill('lab');
  await page.locator('#registerButton').click();
  await page.waitForTimeout(1500);
  await go('/#/login');
  await page.locator('#email').fill(email);
  await page.locator('#password').fill(password);
  await page.locator('#loginButton').click();
  await page.waitForURL(/search/);
  await page.getByRole('button', { name: /Add to Basket/i }).first().click();
  await page.waitForTimeout(800);
  for (const path of ['/#/basket', '/#/about', '/#/contact', '/#/photo-wall', '/#/order-history', '/#/privacy-security/privacy-policy'])
    await go(path);
  console.log(JSON.stringify({ requests }));
  await browser.close();
})().catch(e => { console.error(e.message); process.exit(1); });
