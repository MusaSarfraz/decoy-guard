// One automated session of normal use: sign in, make a repository, look around, open an issue.
const { chromium } = require('playwright');
(async () => {
  const base = process.env.BASE, browser = await chromium.launch(), page = await browser.newPage();
  page.setDefaultTimeout(20000);
  let requests = 0; page.on('request', () => requests++);
  const go = async path => { await page.goto(base + path); await page.waitForTimeout(500); };
  await go('/user/login');
  await page.locator('#user_name').fill('tester');
  await page.locator('#password').fill('Lab-only-passw0rd!');
  await page.getByRole('button', { name: /sign in/i }).first().click();
  await page.waitForTimeout(1500);
  const repo = 'demo' + Date.now();
  await go('/repo/create');
  await page.locator('#repo_name').fill(repo);
  await page.locator('input[name=auto_init]').check({ force: true });
  await page.getByRole('button', { name: /create repository/i }).click();
  await page.waitForURL(new RegExp(repo));
  for (const path of [`/tester/${repo}/src/branch/main/README.md`, `/tester/${repo}/commits/branch/main`, `/tester/${repo}/issues`])
    await go(path);
  await go(`/tester/${repo}/issues/new`);
  await page.locator('input[name=title]').fill('A normal issue');
  await page.getByRole('button', { name: /create issue/i }).click();
  await page.waitForURL(/issues\/\d+/);
  for (const path of ['/explore/repos', '/tester', '/user/settings', '/notifications', `/tester/${repo}/settings`, '/api/swagger'])
    await go(path);
  console.log(JSON.stringify({ requests }));
  await browser.close();
})().catch(e => { console.error(e.message); process.exit(1); });
