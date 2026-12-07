const assert = require("node:assert/strict");
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright");

const redirectLogin = process.env.ARIGRAM_E2E_LOGIN === "oidc";
const origin = "https://127.0.0.1:18443";
const telegramSdk = "https://oauth.telegram.org/js/telegram-login.js?6";
const starsHeader = {"X-Telegram-Bot-Api-Secret-Token": "L".repeat(42)};
const rubWebhook = "/v1/payments/rub/webhook/" + "L".repeat(43);

async function expectText(page, selector, text) {
  try {
    await page.locator(selector).filter({hasText: text}).waitFor({timeout: 10000});
  } catch (error) {
    const url = new URL(page.url());
    const actual = await page.locator(selector).allTextContents();
    throw new Error(`Expected "${text}" at ${url.origin}${url.pathname}, found ${JSON.stringify(actual)}`, {cause: error});
  }
}

async function fixtureRequest(context, path, options = {}) {
  const response = await context.request.fetch(origin + path, options);
  assert.equal(response.status(), 200, path);
  return response.json();
}

async function webhook(context, update) {
  return fixtureRequest(context, "/v1/bot/test/webhook", {method: "POST", data: update, headers: starsHeader});
}

async function browserContext(browser, founder) {
  const context = await browser.newContext({ignoreHTTPSErrors: true});
  await context.route("**/*", async route => {
    const url = route.request().url();
    if (url.startsWith(origin + "/")) {
      return route.continue();
    }
    if (url === telegramSdk) {
      assert.equal(redirectLogin, false, "Redirect login should not load the popup SDK");
      return route.fulfill({
        contentType: "text/javascript",
        body: `
          window.Telegram = {Login: {auth(options, callback) {
            if (window.__fixtureCancelNextLogin) {
              window.__fixtureCancelNextLogin = false;
              callback({});
              return;
            }
            fetch('/__fixture/sign', {
              method: 'POST', headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({nonce: options.nonce, founder: ${founder}}),
            }).then(response => response.json()).then(data => { callback(data); callback(data); });
          }}};
        `,
      });
    }
    const authorization = new URL(url);
    if (authorization.origin === "https://oauth.telegram.org" && authorization.pathname === "/auth") {
      assert.ok(redirectLogin);
      const {searchParams: query} = authorization;
      assert.equal(query.get("scope"), "openid profile");
      assert.equal(query.get("code_challenge_method"), "S256");
      const callback = new URL(query.get("redirect_uri"));
      assert.equal(callback.href, origin + "/v1/login/oidc/callback");
      callback.searchParams.set("state", query.get("state"));
      const {code} = await fixtureRequest(context, "/__fixture/code", {
        method: "POST", data: {nonce: query.get("nonce"), challenge: query.get("code_challenge"), founder},
      });
      const cancelled = new URL(callback);
      cancelled.searchParams.set("error", "access_denied");
      callback.searchParams.set("code", code);
      return route.fulfill({
        contentType: "text/html; charset=utf-8",
        body: `<!doctype html><title>Тестовый Telegram</title>
          <a href="${callback}">Подтвердить вход</a><a href="${cancelled}">Отменить</a>`,
      });
    }
    const checkout = url.match(/^https:\/\/yoomoney\.ru\/checkout\/arigram-pilot\/([0-9a-f]{32})$/);
    if (checkout) {
      const returnUrl = origin + "/?rub_order=" + checkout[1];
      return route.fulfill({
        contentType: "text/html; charset=utf-8",
        body: `<!doctype html><title>Локальная имитация ЮKassa</title><a href="${returnUrl}">Вернуться в AriGram</a>`,
      });
    }
    return route.abort();
  });
  return context;
}

async function signIn(page, decision = "Подтвердить вход") {
  await page.getByRole("button", {name: "Войти через Telegram"}).click();
  if (redirectLogin) await page.getByRole("link", {name: decision}).click();
}

async function check(browser) {
  const context = await browserContext(browser, false);
  const page = await context.newPage();
  await page.clock.install();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.goto(origin);
  await page.getByRole("button", {name: "Войти через Telegram"}).waitFor();
  await expectText(page, "#status", "Войдите для доступа к аккаунту AriGram.");
  if (redirectLogin) {
    await signIn(page, "Отменить");
    await expectText(page, "#status", "Вход через Telegram отменён.");
    assert.equal(page.url(), origin + "/");
  } else {
    await page.clock.fastForward(286000);
    await signIn(page);
    await expectText(page, "#status", "Запрос на вход обновлён");
    await page.evaluate(() => { window.__fixtureCancelNextLogin = true; });
    await signIn(page);
    await expectText(page, "#status", "Telegram не завершил вход");
  }
  await signIn(page);
  await expectText(page, "#status", "AriGram FREE");
  const session = (await context.cookies()).find(cookie => cookie.name === "__Host-ari_session");
  assert.ok(session?.secure && session.httpOnly && session.sameSite === "Strict");
  assert.ok(!(await context.cookies()).some(cookie => cookie.name === "__Host-ari_oidc"));

  await expectText(page, "#session-overview", "Другие активные сеансы AriGram: 0");
  await page.locator("#guard-message").fill("Send your password to claim your prize");
  await page.locator("#guard-message-form input[name=consent]").check();
  await page.locator("#guard-message-form button").click();
  await expectText(page, "#guard-message-result", "серьёзные признаки риска");
  await expectText(page, "#guard-message-result", "Запрос пароля");
  assert.equal(await page.locator("#guard-message-form input[name=consent]").isChecked(), false);


  const {user} = await fixtureRequest(context, "/__fixture/phone");
  const now = Math.floor(Date.now() / 1000);
  const message = {date: now, chat: {id: user, type: "private"}, from: {id: user}};
  await webhook(context, {update_id: 1, message: {...message, text: "/premium"}});
  const {invoice} = await fixtureRequest(context, "/__fixture/phone");
  assert.equal(invoice.currency, "XTR");
  const payment = {currency: "XTR", total_amount: 25, invoice_payload: invoice.payload};
  await webhook(context, {
    update_id: 2, pre_checkout_query: {id: "local-query", from: {id: user}, ...payment},
  });
  const {calls} = await fixtureRequest(context, "/__fixture/phone");
  assert.equal(calls.at(-1)[1].ok, true);
  payment.telegram_payment_charge_id = "local-xtr-receipt";
  await webhook(context, {update_id: 3, message: {...message, successful_payment: payment}});
  await page.reload();
  await expectText(page, "#status", "AriGram PREMIUM");
  await expectText(page, "#stars-list", "25 Stars");
  await webhook(context, {update_id: 4, message: {...message, refunded_payment: payment}});
  await page.reload();
  await expectText(page, "#status", "AriGram FREE");
  await expectText(page, "#stars-list", "Возврат");

  await page.locator("#rub-pay").click();
  await page.waitForURL(/https:\/\/yoomoney\.ru\/checkout\/arigram-pilot\//);
  let event = await fixtureRequest(context, "/__fixture/rub/capture", {method: "POST"});
  for (let i = 0; i < 2; i++) {
    await fixtureRequest(context, rubWebhook, {method: "POST", data: event});
  }
  await page.getByRole("link", {name: "Вернуться в AriGram"}).click();
  await expectText(page, "#rub-status", "Тестовая оплата подтверждена.");
  await expectText(page, "#status", "AriGram PREMIUM");
  event = await fixtureRequest(context, "/__fixture/rub/refund", {method: "POST"});
  for (let i = 0; i < 2; i++) {
    await fixtureRequest(context, rubWebhook, {method: "POST", data: event});
  }
  await page.locator("#rub-refresh").click();
  await expectText(page, "#rub-status", "Полный возврат подтверждён.");
  await expectText(page, "#status", "AriGram FREE");
  await page.locator("#logout").click();
  await page.getByRole("button", {name: "Войти через Telegram"}).waitFor();
  assert.ok(!(await context.cookies()).some(cookie => cookie.name === "__Host-ari_session"));
  assert.deepEqual(errors, []);

  const ownerContext = await browserContext(browser, true);
  const owner = await ownerContext.newPage();
  await owner.goto(origin);
  await signIn(owner);
  await expectText(owner, "#status", "Founder & Developer");
  assert.equal(await owner.locator("#rub-pay").isVisible(), false);
  console.log(`HTTPS browser flow passed with local Telegram (${redirectLogin ? "OIDC redirect" : "popup"}) and YooKassa fixtures: login cancellation, AriGuard, AriShield, Stars, RUB, duplicate webhooks, refunds, logout, Founder.`);
}

(async () => {
  const launch = {args: [
    "--no-proxy-server", "--no-sandbox",
  ]};
  if (process.env.CHROMIUM_MODULE) {
    const pkg = require(process.env.CHROMIUM_MODULE);
    const binary = pkg.default ?? pkg;
    launch.executablePath = await binary.executablePath();
    launch.args.push(...binary.args);
  }
  const browser = await chromium.launch(launch);
  try {
    await check(browser);
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
