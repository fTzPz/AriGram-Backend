const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || "playwright");
const {checkAccountTools, checkControlSupport} = require("./account-tools.cjs");
const {checkBotVpn} = require("./bot-vpn.cjs");

const redirectLogin = process.env.ARIGRAM_E2E_LOGIN === "oidc";
const origin = "https://127.0.0.1:18443";
const telegramSdk = "https://oauth.telegram.org/js/telegram-login.js?6";
const starsHeader = {"X-Telegram-Bot-Api-Secret-Token": "L".repeat(42)};
const rubWebhook = "/v1/payments/rub/webhook/" + "L".repeat(43);
const vpnNodeToken = crypto.createHash("sha256").update("local-e2e-node").digest("base64url");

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
  context.setDefaultTimeout(10000);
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

async function checkLocalTools(page) {
  await page.locator("#moderation-form input[name=invites]").check();
  for (const text of [
    '"https://t.me/+invite"', "'t.me/+invite'", "«telegram.me/joinchat/invite»",
    "“tg://join?invite=invite”", "{t.me/+invite}", "<https://t.me/+invite>",
    "\u2028t.me/+invite",
  ]) {
    await page.locator("#moderation-text").fill(text);
    await page.locator("#moderation-form button").click();
    await expectText(page, "#moderation-result", "Найдена пригласительная ссылка Telegram.");
  }
  for (const text of [
    "https://t.me.example/+invite", "https://example.com/t.me/+invite",
    "user@t.me/+invite", "evilt.me/+invite",
  ]) {
    await page.locator("#moderation-text").fill(text);
    await page.locator("#moderation-form button").click();
    await expectText(page, "#moderation-result", "По этим правилам совпадений нет.");
  }
  await page.locator("#guard-url").fill("http://router.");
  await page.locator("#guard-form button").click();
  await expectText(page, "#guard-result", "Имя хоста без доменной зоны.");
}

async function confirmVpnNode(context, expectedClients) {
  const headers = {Authorization: "Bearer " + vpnNodeToken};
  const lease = await fixtureRequest(context, "/v1/vpn/nodes/e2e-node/lease", {headers});
  assert.equal(lease.clients.length, expectedClients);
  assert.match(lease.configuration_digest, /^[a-f0-9]{64}$/);
  await fixtureRequest(context, "/v1/vpn/nodes/e2e-node/ack", {
    method: "POST", headers, data: {
      lease_id: lease.lease_id, revision: lease.revision, expires_at: lease.expires_at, ready: true,
    },
  });
  return lease;
}

async function activateWhenConfirmed(page, context, row, count) {
  await confirmVpnNode(context, count - 1);
  const pending = page.waitForResponse(r => r.url().endsWith("/activate"));
  await row.getByRole("button", {name: "Создать ссылку", exact: true}).click();
  const reserved = await pending;
  assert.equal(reserved.status(), 202);
  assert.ok(!("url" in await reserved.json()));
  await expectText(page, "#vpn-access-status", "Узел ещё не подтвердил профиль");
  assert.ok(await page.locator("#vpn-access-link-panel").isHidden());
  assert.equal(await page.locator("#vpn-access-link").inputValue(), "");
  const lease = await confirmVpnNode(context, count);
  const confirmed = page.waitForResponse(r => r.url().endsWith("/activate"));
  await row.getByRole("button", {name: "Создать ссылку", exact: true}).click();
  assert.equal((await confirmed).status(), 200);
  return lease;
}

async function checkVpnSubscriptions(page, context) {
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 1");
  await page.locator("#vpn-device-name").fill("Мой Android <test>");
  await page.locator("#vpn-access-create button").click();
  await expectText(page, "#vpn-access-devices", "Мой Android <test>");
  await expectText(page, "#vpn-access-devices", "Ждём подтверждения серверов");
  assert.equal(await page.locator("#vpn-access-devices test").count(), 0);
  const device = page.locator("#vpn-access-devices li[data-device-id]").first();
  const deviceId = await device.getAttribute("data-device-id");
  const lease = await activateWhenConfirmed(page, context, device, 1);
  await expectText(page, "#vpn-access-link-status", "Ссылка показана только сейчас");
  const firstLink = await page.locator("#vpn-access-link").inputValue();
  assert.match(firstLink, /^https:\/\/127\.0\.0\.1:18443\/v1\/vpn\/sub\/[A-Za-z0-9_-]{43}$/);
  await page.locator("#vpn-access-refresh").click();
  await expectText(page, "#vpn-access-devices", "Доступ настроен на серверах · узлов: 1");
  const download = await context.request.get(firstLink);
  assert.equal(download.status(), 200);
  assert.equal(download.headers()["cache-control"], "no-store");
  assert.equal(download.headers()["profile-update-interval"], "1");
  const uri = Buffer.from(await download.text(), "base64").toString("utf8").trim();
  const profile = new URL(uri);
  assert.equal(profile.protocol, "vless:");
  assert.equal(profile.username, lease.clients[0].id);
  assert.equal(profile.searchParams.get("security"), "reality");
  assert.equal(profile.searchParams.get("flow"), "xtls-rprx-vision");
  const native = await context.request.get(firstLink + "?format=arigram");
  assert.equal(native.status(), 200);
  assert.equal((await native.json()).servers[0].uri, uri);
  await device.getByText("Переименовать", {exact: true}).click();
  await device.getByLabel("Новое имя устройства").fill("Рабочий Android <test>");
  await device.getByRole("button", {name: "Сохранить имя", exact: true}).click();
  await expectText(page, `[data-device-id="${deviceId}"]`, "Рабочий Android <test>");
  await page.locator("#vpn-access-refresh").click();
  await expectText(page, `[data-device-id="${deviceId}"]`, "Рабочий Android <test>");
  assert.equal(await device.locator("test").count(), 0);
  assert.equal(await page.locator("#vpn-access-link").inputValue(), firstLink);
  assert.equal((await context.request.get(firstLink)).status(), 200);
  const saved = await page.evaluate(() => ({local: {...localStorage}, session: {...sessionStorage}}));
  assert.ok(!JSON.stringify(saved).includes(firstLink), "Subscription credentials must not enter web storage");
  const exported = await fixtureRequest(context, "/v1/privacy/export");
  assert.ok(!JSON.stringify(exported).includes(lease.clients[0].id));
  assert.ok(!JSON.stringify(exported).includes(firstLink));
  if (process.env.ARIGRAM_E2E_SCREENSHOT) {
    // Review the real account UI without capturing a bearer credential.
    await page.evaluate(() => clearVpnAccessLink());
    await page.locator("#vpn-access-panel").screenshot({path: process.env.ARIGRAM_E2E_SCREENSHOT});
  }

  page.once("dialog", dialog => dialog.accept());
  await device.getByRole("button", {name: "Обновить ссылку", exact: true}).click();
  await expectText(page, "#vpn-access-link-status", "Ссылка показана только сейчас");
  const secondLink = await page.locator("#vpn-access-link").inputValue();
  assert.notEqual(firstLink, secondLink);
  assert.equal((await context.request.get(firstLink)).status(), 401);
  assert.equal((await context.request.get(secondLink)).status(), 200);
  page.once("dialog", dialog => dialog.accept());
  const reset = page.waitForResponse(r => r.url().endsWith("/reset-profiles"));
  await device.getByRole("button", {name: "Сменить ключи профиля", exact: true}).click();
  assert.equal((await reset).status(), 200);
  await expectText(page, "#vpn-access-link-status", "Ссылка показана только сейчас");
  const thirdLink = await page.locator("#vpn-access-link").inputValue();
  assert.ok(thirdLink && thirdLink !== secondLink);
  assert.equal((await context.request.get(secondLink)).status(), 401);
  assert.equal((await context.request.get(thirdLink)).status(), 503);
  const updatedLease = await confirmVpnNode(context, 1);
  assert.ok(updatedLease.clients[0].id !== lease.clients[0].id);
  assert.equal((await context.request.get(thirdLink)).status(), 200);
  page.once("dialog", dialog => dialog.accept());
  await device.getByRole("button", {name: "Отозвать устройство", exact: true}).click();
  await expectText(page, "#vpn-access-devices", "Отзыв доступа выполняется");
  assert.equal(await page.locator("#vpn-access-link").inputValue(), "");
  assert.equal((await context.request.get(secondLink)).status(), 401);
  assert.equal((await context.request.get(thirdLink)).status(), 401);
  await confirmVpnNode(context, 0);
  await page.locator("#vpn-access-refresh").click();
  await expectText(page, `[data-device-id="${deviceId}"]`, "Доступ отозван");
  await page.reload();
  await expectText(page, "#status", "AriGram FREE");
  assert.equal(await page.locator("#vpn-access-link").inputValue(), "");
}

async function checkVpnPairing(page, context) {
  const native = await context.browser().newContext({ignoreHTTPSErrors: true});
  try {
    const proof = crypto.randomBytes(32).toString("base64url");
    const token = crypto.randomBytes(32).toString("base64url");
    const digest = value => crypto.createHash("sha256").update(value, "ascii").digest("hex");
    const started = await native.request.post(origin + "/v1/vpn/pairings", {
      data: {name: "AriVPN Windows <fixture>", platform: "windows", proof_digest: digest(proof), token_digest: digest(token)},
    });
    assert.equal(started.status(), 201);
    const {code, verification_url: verificationUrl} = await started.json();
    assert.equal(verificationUrl, origin + "/#vpn-pairing");
    await page.goto(verificationUrl);
    await page.locator("#vpn-pairing").waitFor();
    const exchange = () => native.request.post(origin + "/v1/vpn/pairings/exchange", {data: {proof}});
    assert.equal((await exchange()).status(), 202);
    await page.locator("#vpn-pairing-code").fill(code.toLowerCase());
    await page.locator("#vpn-pairing-form button[type=submit]").click();
    await expectText(page, "#vpn-pairing-status", "Разрешить доступ устройству «AriVPN Windows <fixture>» (Windows) для аккаунта Telegram 4242?");
    assert.equal(await page.locator("#vpn-pairing-status fixture").count(), 0);
    assert.equal((await exchange()).status(), 202);
    await page.locator("#vpn-pairing-approve").click();
    await expectText(page, "#vpn-pairing-status", "Доступ разрешён. Продолжи в приложении AriVPN.");
    assert.equal(await page.locator("#vpn-pairing-code").inputValue(), "");
    const claimed = await exchange();
    assert.equal(claimed.status(), 200);
    const {device_id: deviceId, state} = await claimed.json();
    assert.equal(state, "pending");
    assert.equal((await exchange()).status(), 404);
    const headers = {Authorization: `Bearer ${token}`};
    const path = origin + "/v1/vpn/native/subscription";
    assert.equal((await native.request.get(path, {headers})).status(), 503);
    const lease = await confirmVpnNode(context, 1);
    const download = await native.request.get(path, {headers});
    assert.equal(download.status(), 200);
    assert.equal(download.headers()["cache-control"], "no-store");
    assert.equal((await download.json()).servers[0].uuid, lease.clients[0].id);
    await page.locator("#vpn-access-refresh").click();
    await expectText(page, `[data-device-id="${deviceId}"]`, "Доступ настроен на серверах");
    await expectText(page, `[data-device-id="${deviceId}"]`, "Срок доступа в приложении AriVPN");
    await expectText(page, `[data-device-id="${deviceId}"]`, "VPN-ссылка ещё не создана.");
    await require("./cloud-native.cjs").checkNativeCloud({page, context, native, token, origin, expectText});
    // Cancel with the original proof, as a client must after a lost exchange
    // response. The completed registration is revoked in the same transaction.
    const cancellation = await native.request.post(origin + "/v1/vpn/pairings/cancel", {data: {proof}});
    assert.equal(cancellation.status(), 202);
    assert.deepEqual(await cancellation.json(), {state: "canceled"});
    assert.equal((await native.request.post(origin + "/v1/vpn/pairings/cancel", {data: {proof}})).status(), 202);
    assert.equal((await exchange()).status(), 404);
    assert.equal((await native.request.delete(path, {headers})).status(), 401);
    assert.equal((await native.request.get(path, {headers})).status(), 401);
    await confirmVpnNode(context, 0);
    await page.locator("#vpn-access-refresh").click();
    await expectText(page, `[data-device-id="${deviceId}"]`, "Доступ отозван");
    console.log("AriVPN pairing passed: HTTPS browser approval, one-use device proof, node ACK and atomic cancellation after exchange.");
  } finally {
    await native.close();
  }
}

async function addPaidVpnDevice(page, name, count) {
  await page.locator("#vpn-device-name").fill(name);
  const created = page.waitForResponse(response =>
    response.url() === origin + "/v1/vpn/devices" && response.request().method() === "POST");
  await page.locator("#vpn-access-create button").click();
  const device = await (await created).json();
  const row = page.locator(`[data-device-id="${device.id}"]`);
  await activateWhenConfirmed(page, page.context(), row, count);
  await expectText(page, "#vpn-access-link-status", "Ссылка показана только сейчас");
  await expectText(page, `[data-device-id="${device.id}"] [data-vpn-link-expiry]`, "Отдельно от Premium");
  return device.id;
}

async function returnToAccount(page) {
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
}

async function check(browser) {
  const context = await browserContext(browser, false);
  const page = await context.newPage();
  await page.clock.install();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("dialog", dialog => {
    if (dialog.type() === "alert") {
      errors.push("Unexpected alert during the account flow");
      void dialog.dismiss();
    }
  });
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
  const start = await context.request.post(origin + "/v1/native/links",
    {data: {platform: "android", expected_id: 4242}});
  assert.equal(start.status(), 201);
  const grant = await start.json();
  const nativeHeaders = {Authorization: "Bearer " + grant.token};
  const endpoint = origin + "/v1/native/account";
  assert.equal((await context.request.get(endpoint, {headers: nativeHeaders})).status(), 202);
  await page.locator("#messenger-link input[name=code]").fill(grant.code);
  await page.locator("#messenger-link input[name=consent]").check();
  await page.locator("#messenger-link button[type=submit]").click();
  await expectText(page, "#link-status", "Подтверждено.");
  assert.equal(await page.locator("#messenger-link input[name=code]").inputValue(), "");
  const nativeAccount = await context.request.get(endpoint, {headers: nativeHeaders});
  assert.equal(nativeAccount.status(), 200);
  assert.equal((await nativeAccount.json()).plan, "FREE");
  assert.equal((await context.request.delete(endpoint, {headers: nativeHeaders})).status(), 204);
  assert.equal((await context.request.get(endpoint, {headers: nativeHeaders})).status(), 401);
  console.log("Messenger device approval, scope and revocation passed.");

  await page.locator("#guard-message").fill("Send your password to claim your prize");
  await page.locator("#guard-message-form input[name=consent]").check();
  await page.locator("#guard-message-form button").click();
  await expectText(page, "#guard-message-result", "серьёзные признаки риска");
  await expectText(page, "#guard-message-result", "Запрос пароля");
  assert.equal(await page.locator("#guard-message-form input[name=consent]").isChecked(), false);
  await checkLocalTools(page);
  const {ticketId} = await checkAccountTools({
    browser, page, context, browserContext, signIn, expectText, fixtureRequest, origin, errors,
  });
  await checkVpnSubscriptions(page, context);
  await checkVpnPairing(page, context);

  let linkIssuances = 0;
  page.on("response", response => {
    const request = response.request();
    if (response.status() === 200 && request.method() === "POST" && /\/v1\/vpn\/devices\/[a-f0-9]{32}\/(activate|subscription-link)$/.test(request.url())) {
      ++linkIssuances;
    }
  });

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
  await returnToAccount(page);
  await expectText(page, "#status", "AriGram PREMIUM");
  await expectText(page, "#status", "Premium до");
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 3");
  await expectText(page, "#stars-list", "25 Stars");
  assert.equal(linkIssuances, 0, "A payment must not create a secret VPN link implicitly");
  await addPaidVpnDevice(page, "Оплаченный Android", 1);
  await addPaidVpnDevice(page, "Оплаченный Windows", 2);
  await confirmVpnNode(context, 2);
  await page.locator("#vpn-access-refresh").click();
  const beforeRefundLink = await page.locator("#vpn-access-link").inputValue();
  await webhook(context, {update_id: 4, message: {...message, refunded_payment: payment}});
  await returnToAccount(page);
  await expectText(page, "#status", "AriGram FREE");
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 1");
  await expectText(page, "#vpn-access-devices", "Устройство вне лимита текущего тарифа");
  await expectText(page, "#stars-list", "Возврат");
  assert.ok(await page.locator("#vpn-access-link").inputValue() === beforeRefundLink,
    "Entitlement refresh must preserve the displayed secret link");
  assert.equal(linkIssuances, 2);
  await confirmVpnNode(context, 1);
  await checkBotVpn({page, context, user, message, webhook, fixtureRequest,
                    expectText, returnToAccount, confirmVpnNode});

  const rubOffers = await page.locator("#rub-offer option").evaluateAll(options =>
    options.map(option => ({id: option.value, label: option.textContent})));
  assert.deepEqual(rubOffers.map(offer => offer.id), ["premium_30d", "premium_90d", "premium_180d", "premium_365d"]);
  for (const [index, days] of [30, 90, 180, 365].entries()) {
    assert.ok(rubOffers[index].label.startsWith(`${days} дней за `));
  }
  await page.locator("#rub-offer").selectOption("premium_90d");
  await expectText(page, "#rub-price", "90 дней за");
  await expectText(page, "#rub-price", "599");
  await page.locator("#rub-pay").click();
  await page.waitForURL(/https:\/\/yoomoney\.ru\/checkout\/arigram-pilot\//);
  const firstRubOrder = (await fixtureRequest(context, "/v1/payments/rub")).latest_order;
  assert.equal(firstRubOrder.duration_days, 90);
  assert.equal(firstRubOrder.amount_kopecks, 59900);
  assert.equal(firstRubOrder.status, "pending");
  await page.getByRole("link", {name: "Вернуться в AriGram"}).click();
  await expectText(page, "#rub-status", "Ожидаем подтверждения оплаты.");
  await expectText(page, "#rub-price", "90 дней за");
  assert.equal(await page.locator("#rub-offer").isDisabled(), true);
  const conflictingOffer = await context.request.post(origin + "/v1/payments/rub/checkout", {
    data: {offer_id: "premium_365d"},
  });
  assert.equal(conflictingOffer.status(), 409);
  assert.deepEqual((await conflictingOffer.json()).detail.order, firstRubOrder);
  const continued = page.waitForRequest(request => new URL(request.url()).pathname === "/v1/payments/rub/checkout");
  await page.getByRole("button", {name: "Продолжить тестовую оплату"}).click();
  assert.deepEqual((await continued).postDataJSON(), {order_id: firstRubOrder.id});
  await page.waitForURL(/https:\/\/yoomoney\.ru\/checkout\/arigram-pilot\//);
  assert.equal((await fixtureRequest(context, "/v1/payments/rub")).latest_order.id, firstRubOrder.id);
  let event = await fixtureRequest(context, "/__fixture/rub/capture", {method: "POST"});
  for (let i = 0; i < 2; i++) {
    await fixtureRequest(context, rubWebhook, {method: "POST", data: event});
  }
  await page.getByRole("link", {name: "Вернуться в AriGram"}).click();
  await expectText(page, "#rub-status", "Тестовая оплата подтверждена.");
  await page.locator("#rub-offer:enabled").waitFor();
  assert.equal(await page.locator("#rub-offer option").count(), 4);
  const paidRubOrder = (await fixtureRequest(context, "/v1/payments/rub")).latest_order;
  assert.equal((await fixtureRequest(context, "/v1/subscription")).expires_at, paidRubOrder.paid_at + 90 * 86400);
  await expectText(page, "#status", "AriGram PREMIUM");
  await expectText(page, "#status", "Premium до");
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 3");
  assert.equal(await page.locator("#vpn-access-devices li").filter({hasText: "Устройство вне лимита"}).count(), 0);
  await addPaidVpnDevice(page, "Третье устройство", 3);
  const heldLink = await page.locator("#vpn-access-link").inputValue();
  const beforeRefund = await fixtureRequest(context, "/v1/vpn/devices");
  const linkExpiries = beforeRefund.devices.map(device => [device.id, device.subscription_expires_at]);
  await confirmVpnNode(context, 3);
  event = await fixtureRequest(context, "/__fixture/rub/refund", {method: "POST"});
  for (let i = 0; i < 2; i++) {
    await fixtureRequest(context, rubWebhook, {method: "POST", data: event});
  }
  await page.locator("#rub-refresh").click();
  await expectText(page, "#rub-status", "Полный возврат подтверждён.");
  await expectText(page, "#status", "AriGram FREE");
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 1");
  const restricted = page.locator("#vpn-access-devices li").filter({hasText: "Устройство вне лимита"});
  assert.equal(await restricted.count(), 2);
  await page.evaluate(() => { setVpnAccessBusy(true); setVpnAccessBusy(false); });
  assert.equal(await restricted.getByRole("button", {name: /(?:Создать|Обновить) ссылку/}).count(), 0);
  assert.equal(await restricted.getByRole("button", {name: "Отозвать устройство", exact: true}).count(), 2);
  assert.ok(await page.locator("#vpn-access-link").inputValue() === heldLink);
  assert.equal(linkIssuances, 3);
  await page.locator("#trial-start").click();
  await expectText(page, "#status", "Пробный доступ до");
  assert.equal(await page.locator("#trial-start").isVisible(), false);
  await returnToAccount(page);
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 1");
  assert.ok((await fixtureRequest(context, "/v1/subscription")).trial.active);
  assert.ok(await page.locator("#vpn-access-link").inputValue() === heldLink);
  console.log("AriGram Premium trial passed: authenticated activation, persistence and independent VPN quota.");
  const {promotion} = await fixtureRequest(context, "/__fixture/phone");
  await page.locator("#promo").fill(promotion);
  await page.locator("#redeem button").click();
  await expectText(page, "#status", "AriGram PREMIUM");
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 3");
  assert.equal(await restricted.count(), 0);
  assert.ok(await page.locator("#vpn-access-link").inputValue() === heldLink,
    "Redeeming Premium must not rotate or clear a secret link");
  assert.equal(linkIssuances, 3);
  const afterRenewal = await fixtureRequest(context, "/v1/vpn/devices");
  assert.deepEqual(afterRenewal.devices.map(device => [device.id, device.subscription_expires_at]), linkExpiries,
    "Premium renewal must preserve the independent VPN grant deadlines");
  const ownerContext = await browserContext(browser, true);
  const owner = await ownerContext.newPage();
  owner.on("pageerror", error => errors.push(error.message));
  await owner.goto(origin);
  await signIn(owner);
  await expectText(owner, "#status", "Founder & Developer");
  await expectText(owner, "#vpn-access-limit", "без тарифного лимита профилей");
  await owner.locator("#themes-form button").click();
  await owner.locator("#themes-files a").first().waitFor();
  assert.equal(await owner.locator("#themes-files a").count(), 3);
  assert.equal(await owner.locator("#rub-pay").isVisible(), false);
  await checkControlSupport({page, context, owner, ownerContext, ticketId, expectText, fixtureRequest, origin});
  await ownerContext.close();
  await page.route(origin + "/v1/logout", route => route.fulfill({status: 503, body: ""}), {times: 1});
  await page.locator("#logout").click();
  await expectText(page, "#status", "Не удалось завершить сеанс.");
  assert.equal(await page.locator("#logout").isEnabled(), true);
  assert.ok((await context.cookies()).some(cookie => cookie.name === "__Host-ari_session"));
  await page.locator("#logout").click();
  await page.getByRole("button", {name: "Войти через Telegram"}).waitFor();
  assert.ok(!(await context.cookies()).some(cookie => cookie.name === "__Host-ari_session"));
  for (const selector of ["#notes-panel", "#support", "#privacy-panel", "#pay-panel"]) {
    assert.equal(await page.locator(selector).isVisible(), false, `${selector} must be hidden after logout`);
  }
  assert.deepEqual(errors, []);
  console.log(`HTTPS browser flow passed with local Telegram (${redirectLogin ? "OIDC redirect" : "popup"}), VPN node ACK and YooKassa fixtures: login cancellation, AriGuard, AriModeration, AriPrivacy, notes/AriSearch, support, Control/MFA, AriThemes, VPN pending/ready/rotate/revoke, Stars/RUB/refund/redeem entitlement refresh, independent VPN deadlines, quota buttons, preserved secret links, duplicate webhooks, logout retry, Founder.`);
}

(async () => {
  const launch = {args: [
    "--no-proxy-server", "--no-sandbox",
  ]};
  if (process.env.ARIGRAM_E2E_CHROMIUM) {
    launch.executablePath = process.env.ARIGRAM_E2E_CHROMIUM;
  } else if (process.env.CHROMIUM_MODULE) {
    const pkg = require(process.env.CHROMIUM_MODULE);
    const binary = pkg.default ?? pkg;
    launch.executablePath = await binary.executablePath();
    launch.args.push(...binary.args);
  }
  const browser = await chromium.launch(launch);
  try {
    await check(browser);
  } catch (error) {
    // Report the failed assertion before cleanup: a browser crash must not
    // hide the useful failure while close() waits for the remaining process.
    console.error(error);
    throw error;
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
