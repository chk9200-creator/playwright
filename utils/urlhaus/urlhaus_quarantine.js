// URLhaus automation: waits 24h, filters online domain URLs, downloads samples to quarantine.
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const DEFAULTS = {
  minAgeHours: 24,
  pollIntervalMinutes: 60,
  maxRows: 50,
  headless: false,
  slowMo: 80,
  quarantineDir: path.join(process.cwd(), 'quarantine'),
  stateFile: path.join(process.cwd(), '.urlhaus-state.json'),
};

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms));

const parseArgs = () => {
  const args = new Map();
  for (const arg of process.argv.slice(2)) {
    const [key, value] = arg.split('=');
    if (key.startsWith('--'))
      args.set(key.slice(2), value ?? '');
  }

  const envBool = (value, fallback) => {
    if (value === undefined)
      return fallback;
    return value === '1' || value === 'true';
  };

  return {
    minAgeHours: Number(args.get('min-age-hours') ?? process.env.MIN_AGE_HOURS ?? DEFAULTS.minAgeHours),
    pollIntervalMinutes: Number(args.get('poll-interval-minutes') ?? process.env.POLL_INTERVAL_MINUTES ?? DEFAULTS.pollIntervalMinutes),
    maxRows: Number(args.get('max-rows') ?? process.env.MAX_ROWS ?? DEFAULTS.maxRows),
    headless: envBool(args.get('headless') ?? process.env.HEADLESS, DEFAULTS.headless),
    slowMo: Number(args.get('slowmo') ?? process.env.SLOWMO ?? DEFAULTS.slowMo),
    quarantineDir: args.get('quarantine-dir') ?? process.env.QUARANTINE_DIR ?? DEFAULTS.quarantineDir,
    stateFile: args.get('state-file') ?? process.env.STATE_FILE ?? DEFAULTS.stateFile,
  };
};

const isIpHostname = (hostname) => {
  if (!hostname)
    return false;
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^[0-9a-f:]+$/i;
  return ipv4.test(hostname) || ipv6.test(hostname);
};

const loadState = (stateFile) => {
  try {
    const raw = fs.readFileSync(stateFile, 'utf8');
    return JSON.parse(raw);
  } catch {
    return { downloaded: [] };
  }
};

const saveState = (stateFile, state) => {
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
};

const humanizePage = async (page) => {
  const viewport = page.viewportSize() ?? { width: 1280, height: 720 };
  for (let i = 0; i < 3; i++) {
    const x = Math.floor(Math.random() * viewport.width);
    const y = Math.floor(Math.random() * viewport.height);
    await page.mouse.move(x, y, { steps: 8 + i });
    await page.waitForTimeout(150 + Math.random() * 200);
  }
  await page.mouse.wheel(0, 300 + Math.random() * 200);
  await page.waitForTimeout(300 + Math.random() * 300);
};

const waitForCaptchaSolve = async (page) => {
  const captchaSelector = 'iframe[src*="captcha"], text=/captcha/i';
  const captchaVisible = await page.locator(captchaSelector).first().isVisible().catch(() => false);
  if (!captchaVisible)
    return;

  console.warn('Captcha detected. Please solve it in the browser window.');
  process.stdin.setEncoding('utf8');
  await new Promise(resolve => process.stdin.once('data', resolve));
};

const parseFirstSeen = (text) => {
  const match = text.match(/\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}/);
  if (!match)
    return null;
  const parsed = new Date(`${match[0]} UTC`);
  if (Number.isNaN(parsed.getTime()))
    return null;
  return parsed;
};

const openDatabase = async (page) => {
  await page.goto('https://urlhaus.abuse.ch/', { waitUntil: 'domcontentloaded' });
  await humanizePage(page);
  await waitForCaptchaSolve(page);

  const link = page.getByRole('link', { name: /URLhaus Database/i });
  if (await link.count()) {
    await link.first().click();
  } else {
    await page.locator('a:has-text("URLhaus Database")').first().click();
  }
  await page.waitForLoadState('domcontentloaded');
  await humanizePage(page);
  await waitForCaptchaSolve(page);
};

const collectCandidates = async (page, options) => {
  const rows = page.locator('table.table tbody tr');
  const count = await rows.count();
  const results = [];
  const limit = Math.min(count, options.maxRows);
  for (let i = 0; i < limit; i++) {
    const row = rows.nth(i);
    const rowText = (await row.innerText()).trim();
    if (!/online/i.test(rowText))
      continue;
    const detailLink = row.locator('a[href*="urlhaus.abuse.ch/url/"], a[href^="/url/"]');
    if (!(await detailLink.count()))
      continue;
    const detailHref = await detailLink.first().getAttribute('href');
    if (!detailHref)
      continue;
    const firstSeen = parseFirstSeen(rowText);
    results.push({ row, detailHref, firstSeen });
  }
  return results;
};

const extractDetails = async (page) => {
  const details = { malwareUrl: null, status: null, firstSeen: null };
  const rows = page.locator('table.table tr');
  const rowCount = await rows.count();

  for (let i = 0; i < rowCount; i++) {
    const row = rows.nth(i);
    const cells = row.locator('td, th');
    if ((await cells.count()) < 2)
      continue;
    const key = (await cells.first().innerText()).trim().toLowerCase();
    const value = (await cells.nth(1).innerText()).trim();
    if (!key || !value)
      continue;

    if (key.startsWith('url')) {
      const link = await row.locator('a[href^="http"]').first().getAttribute('href');
      details.malwareUrl = link ?? value;
    }
    if (key.startsWith('status'))
      details.status = value;
    if (key.includes('first')) {
      const parsed = parseFirstSeen(value) ?? parseFirstSeen(`${value} 00:00`);
      details.firstSeen = parsed;
    }
  }

  return details;
};

const downloadSample = async (page, url, quarantineDir) => {
  const downloadButtons = page.getByRole('link', { name: /download/i }).or(
    page.getByRole('button', { name: /download/i })
  );

  if (!(await downloadButtons.count()))
    return null;

  await humanizePage(page);
  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout: 60_000 }),
    downloadButtons.first().click(),
  ]);

  const suggested = download.suggestedFilename();
  const targetPath = path.join(quarantineDir, suggested);
  await download.saveAs(targetPath);
  return targetPath;
};

const runOnce = async (page, options, state) => {
  await openDatabase(page);

  const candidates = await collectCandidates(page, options);
  const cutoff = Date.now() - options.minAgeHours * 60 * 60 * 1000;

  for (const candidate of candidates) {
    await candidate.row.locator('a[href*="urlhaus.abuse.ch/url/"], a[href^="/url/"]').first().click();
    await page.waitForLoadState('domcontentloaded');
    await humanizePage(page);
    await waitForCaptchaSolve(page);

    const details = await extractDetails(page);
    if (!details.malwareUrl) {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      continue;
    }

    if (details.status && !/online/i.test(details.status)) {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      continue;
    }

    const seenDate = details.firstSeen ?? candidate.firstSeen;
    if (seenDate && seenDate.getTime() > cutoff) {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      continue;
    }

    if (state.downloaded.includes(details.malwareUrl)) {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      continue;
    }

    let parsed;
    try {
      parsed = new URL(details.malwareUrl);
    } catch {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      continue;
    }

    if (isIpHostname(parsed.hostname)) {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      continue;
    }

    const downloadedPath = await downloadSample(page, details.malwareUrl, options.quarantineDir);
    if (downloadedPath) {
      state.downloaded.push(details.malwareUrl);
      saveState(options.stateFile, state);
      console.log(`Downloaded ${details.malwareUrl} -> ${downloadedPath}`);
    }

    await page.goBack({ waitUntil: 'domcontentloaded' });
    await humanizePage(page);
  }
};

const ensureDirectories = (options) => {
  fs.mkdirSync(options.quarantineDir, { recursive: true });
};

const main = async () => {
  const options = parseArgs();
  ensureDirectories(options);
  const state = loadState(options.stateFile);

  const browser = await chromium.launch({
    headless: options.headless,
    slowMo: options.slowMo,
  });

  const context = await browser.newContext({
    viewport: { width: 1280, height: 720 },
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
  });

  const page = await context.newPage();

  while (true) {
    try {
      await runOnce(page, options, state);
    } catch (error) {
      console.error('Run failed:', error);
    }

    const delayMs = options.pollIntervalMinutes * 60 * 1000;
    console.log(`Sleeping for ${options.pollIntervalMinutes} minutes...`);
    await sleep(delayMs);
  }
};

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
