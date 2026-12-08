const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {checkCloud} = require("./cloud.cjs");

async function screenshot(page, selector, name) {
  if (!process.env.ARIGRAM_E2E_EVIDENCE) return;
  fs.mkdirSync(process.env.ARIGRAM_E2E_EVIDENCE, {recursive: true});
  const mode = process.env.ARIGRAM_E2E_LOGIN === "oidc" ? "oidc" : "popup";
  await page.locator(selector).screenshot({
    path: path.join(process.env.ARIGRAM_E2E_EVIDENCE, `${name}-${mode}.png`),
  });
}

async function exportAccount(page) {
  const downloaded = page.waitForEvent("download");
  await page.locator("#export").click();
  const download = await downloaded;
  assert.equal(download.suggestedFilename(), "arigram-data.json");
  const chunks = [];
  for await (const chunk of await download.createReadStream()) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function checkAccountTools({browser, page, context, browserContext, signIn, expectText, fixtureRequest, origin, errors}) {
  const title = "<b>План приёмки</b>";
  const original = "СВОЙ ЧЕРНОВИК <img src=x onerror=alert(1)>";
  await expectText(page, "#notes-list", "У вас пока нет сохранённых заметок.");
  await page.locator("#note-title").fill(title);
  await page.locator("#note-body").fill(original);
  await page.locator("#save-note").click();
  await expectText(page, "#notes-status", "Заметка сохранена.");
  await expectText(page, "#notes-list", original);
  assert.equal(await page.locator("#notes-list b, #notes-list img").count(), 0);
  await page.locator("#notes-query").fill("ПРИЁМКИ черновик");
  await expectText(page, "#notes-list", title);
  await page.locator("#notes-query").fill("несуществующий запрос");
  await expectText(page, "#notes-list", "Заметок по этому запросу нет.");
  await page.locator("#notes-query").fill("");

  const peerContext = await browserContext(browser, false);
  const peer = await peerContext.newPage();
  peer.on("pageerror", error => errors.push(error.message));
  try {
    await peer.goto(origin);
    await signIn(peer);
    await expectText(peer, "#status", "AriGram FREE");
    await expectText(peer, "#notes-list", title);
    await checkCloud({page, peer, context, peerContext, origin, expectText, exportAccount});
    await peer.locator("#notes-list button").click();
    const changed = "Версия, сохранённая на втором устройстве.";
    await peer.locator("#note-body").fill(changed);
    await peer.locator("#save-note").click();
    await expectText(peer, "#notes-status", "Заметка сохранена.");

    const draft = "Мой несохранённый черновик остаётся в форме.";
    await page.locator("#note-body").fill(draft);
    await page.locator("#save-note").click();
    await expectText(page, "#notes-status", "Заметка изменилась на другом устройстве.");
    assert.equal(await page.locator("#note-body").inputValue(), draft);
    await page.locator("#refresh-notes").click();
    await expectText(page, "#notes-list", changed);
    assert.equal(await page.locator("#note-body").inputValue(), draft);
    await screenshot(page, "#notes-panel", "NotesConflict");
    page.once("dialog", dialog => dialog.dismiss());
    await page.locator("#notes-list button").click();
    assert.equal(await page.locator("#note-body").inputValue(), draft);
    page.once("dialog", dialog => dialog.accept());
    await page.locator("#notes-list button").click();
    assert.equal(await page.locator("#note-body").inputValue(), changed);

    const exported = await exportAccount(page);
    assert.equal(exported.personal_notes.length, 1);
    assert.equal(exported.personal_notes[0].body, changed);
    assert.equal(exported.personal_notes[0].revision, 2);
    page.once("dialog", dialog => dialog.dismiss());
    await page.locator("#delete-note").click();
    await expectText(page, "#notes-list", title);
    page.once("dialog", dialog => dialog.accept());
    await page.locator("#delete-note").click();
    await expectText(page, "#notes-status", "Заметка удалена.");
    await expectText(page, "#notes-list", "У вас пока нет сохранённых заметок.");

    await page.locator("#refresh-sessions").click();
    await expectText(page, "#session-overview", "Другие активные сеансы AriGram: 1");
    page.once("dialog", dialog => dialog.accept());
    await page.locator("#revoke-sessions").click();
    await expectText(page, "#privacy-status", "Завершено сеансов AriGram: 1");
    await expectText(page, "#session-overview", "Другие активные сеансы AriGram: 0");
    assert.equal((await context.request.get(origin + "/v1/subscription")).status(), 200);
    assert.equal((await peerContext.request.get(origin + "/v1/subscription")).status(), 401);
    await peer.reload();
    await peer.getByRole("button", {name: "Войти через Telegram"}).waitFor();
    assert.equal(await peer.locator("#notes-panel").isVisible(), false);
  } finally {
    await peerContext.close();
  }

  await page.locator("#note-title").fill("Статус AriGram");
  await page.locator("#note-body").fill("Заметка текущего пользователя для проверки изоляции и экспорта.");
  await page.locator("#save-note").click();
  await expectText(page, "#notes-status", "Заметка сохранена.");
  await expectText(page, "#notes-list", "Статус AriGram");
  console.log("Notes and privacy passed: cross-session conflict, retained draft, export, delete and session revocation.");

  await page.locator("#ai-panel").waitFor({state: "visible"});
  await page.locator("#ai-text").fill("Мой собственный тестовый текст: draft");
  await page.locator("#ai-form button").click();
  assert.deepEqual((await fixtureRequest(context, "/__fixture/ai")).tasks, [],
    "The browser must require consent before sending text to AriAI");
  for (const task of ["draft", "rewrite", "summarize"]) {
    await page.locator("#ai-task").selectOption(task);
    await page.locator("#ai-text").fill(`Мой собственный тестовый текст: ${task}`);
    await page.locator("#ai-form input[name=own_text]").check();
    await page.locator("#ai-form button").click();
    await expectText(page, "#ai-result", `Локальный ответ (${task}): <b>Тестовый текст</b>`);
    assert.equal(await page.locator("#ai-result b").count(), 0);
    assert.equal(await page.locator("#ai-form input[name=own_text]").isChecked(), false);
  }
  console.log("AriAI consent and three task flows passed with the local provider fixture.");
  await screenshot(page, "#ai-panel", "AriAI-local-fixture");
  await page.locator("#ai-form input[name=own_text]").check();
  await page.locator("#ai-form button").click();
  await expectText(page, "#ai-status", "Дневной лимит AriAI исчерпан.");
  assert.equal(await page.locator("#ai-form button").isEnabled(), true);
  assert.deepEqual((await fixtureRequest(context, "/__fixture/ai")).tasks, ["draft", "rewrite", "summarize"]);
  console.log("AriAI quota feedback passed; the rejected fourth request did not reach the provider fixture.");

  await page.locator("#moderation-form input[name=invites]").uncheck();
  await page.locator("#moderation-rules").fill("СПАМ\nплатная реклама");
  await page.locator("#moderation-text").fill("В этой группе запрещена платная реклама.");
  await page.locator("#moderation-form button").click();
  await expectText(page, "#moderation-result", "Совпадение с правилом: платная реклама");
  console.log("AriModeration phrase flow passed.");

  await page.locator("#ticket-category").selectOption("BUG");
  const description = "Проверка заметок AriGram: <img src=x onerror=alert(1)>";
  await page.locator("#ticket-description").fill(description);
  await page.locator("#new-ticket button").click();
  console.log("Support form submitted; checking the user-visible result.");
  await expectText(page, "#support-status", "Обращение отправлено.");
  await expectText(page, "#ticket-history", description);
  const tickets = await fixtureRequest(context, "/v1/support/tickets");
  assert.equal(tickets.length, 1);
  const {id: ticketId} = tickets[0];
  assert.equal(await page.locator("#ticket-history img").count(), 0);
  assert.equal((await context.request.get(origin + "/v1/control/summary")).status(), 403);
  assert.equal(await page.locator("#mfa").isVisible(), false);
  console.log("Account tools passed: notes create/search/cross-session conflict/draft preservation/delete/export, session revocation, AriAI consent/three tasks/quota, moderation phrase, support submission and safe text rendering.");
  return {ticketId};
}

async function checkControlSupport({page, context, owner, ownerContext, ticketId, expectText, fixtureRequest, origin}) {
  await expectText(owner, "#notes-list", "У вас пока нет сохранённых заметок.");
  assert.equal(await owner.locator("#ticket-history li").count(), 0);
  assert.deepEqual((await fixtureRequest(ownerContext, "/v1/privacy/export")).personal_notes, []);
  assert.equal((await ownerContext.request.get(origin + "/v1/control/summary")).status(), 403);
  assert.equal(await owner.locator("#summary").isVisible(), false);
  const mfa = await fixtureRequest(ownerContext, "/__fixture/control-code");
  await owner.locator("#code").fill(mfa.invalid_code);
  await owner.locator("#mfa button").click();
  await expectText(owner, "#status", "Код не принят.");

  // A transient connection failure must leave Control usable for another attempt.
  await owner.route(origin + "/v1/control/elevate", route => route.abort(), {times: 1});
  await owner.locator("#code").fill(mfa.code);
  await owner.locator("#mfa button").click();
  await expectText(owner, "#status", "Не удалось открыть AriGram Control. Проверьте соединение и повторите.");
  assert.equal(await owner.locator("#mfa button").isEnabled(), true);
  const retryMfa = await fixtureRequest(ownerContext, "/__fixture/control-code");
  await owner.locator("#code").fill(retryMfa.code);
  await owner.locator("#mfa button").click();
  await expectText(owner, "#status", "AriGram Control");
  await expectText(owner, "#summary", "Подтверждённые аккаунты");
  const summary = await fixtureRequest(ownerContext, "/v1/control/summary");
  assert.equal(summary.verified_accounts, 2);
  assert.equal(summary.open_tickets, 1);
  assert.equal(summary.telegram_test_ledger.refunds, 1);
  assert.equal(summary.rub_test_ledger.unrefunded_kopecks, 0);
  assert.equal((await ownerContext.request.post(origin + "/v1/control/elevate", {
    data: {code: retryMfa.code},
  })).status(), 403, "An accepted TOTP code must not be replayable");
  await screenshot(owner, "#summary", "ControlSummary");

  const reply = "Ответ на тестовое обращение: <img src=x onerror=alert(1)>";
  await owner.getByRole("textbox", {name: `Ответ на обращение #${ticketId}`, exact: true}).fill(reply);
  await owner.locator("#ticket-queue button").click();
  await expectText(owner, "#queue-status", "Открытых обращений нет.");
  await page.reload();
  await expectText(page, "#ticket-history", "Есть ответ");
  await expectText(page, "#ticket-history", reply);
  assert.equal(await page.locator("#ticket-history img").count(), 0);
  await page.getByRole("button", {name: "Закрыть обращение", exact: true}).click();
  await expectText(page, "#support-status", "Обращение закрыто.");
  await expectText(page, "#ticket-history", "Закрыто");
  const exported = await exportAccount(page);
  assert.equal(exported.personal_notes[0].title, "Статус AriGram");
  assert.equal(exported.support_tickets[0].reply, reply);
  assert.equal(exported.support_tickets[0].status, "CLOSED");
  assert.equal(exported.ai_daily_usage[0].calls, 3);
  await screenshot(page, "#support", "SupportResolved");

  await owner.locator("#duration-days").fill("3");
  await owner.locator("#new-promo button").click();
  await owner.locator("#new-promo-result").filter({hasText: /^[A-Za-z0-9_-]{32}$/}).waitFor();
  const promotion = await owner.locator("#new-promo-result").textContent();
  const before = await fixtureRequest(context, "/v1/subscription");
  await page.locator("#promo").fill(promotion);
  const redeemed = page.waitForResponse(response =>
    response.url() === origin + "/v1/promos/redeem" && response.request().method() === "POST");
  await page.locator("#redeem button").click();
  assert.equal((await redeemed).status(), 200);
  await expectText(page, "#status", "AriGram PREMIUM");
  const after = await fixtureRequest(context, "/v1/subscription");
  assert.equal(after.expires_at - before.expires_at, 3 * 86400);
  await page.locator("#promo").fill(promotion);
  await page.locator("#redeem button").click();
  await expectText(page, "#status", "Промокод недоступен.");
  assert.equal((await fixtureRequest(context, "/v1/subscription")).expires_at, after.expires_at);
  console.log("Control and support passed: account isolation, MFA required/wrong code/network retry/replay rejection, summary after test refunds, support reply/close/export, limited promo creation/redemption/reuse rejection.");
}

module.exports = {checkAccountTools, checkControlSupport};
