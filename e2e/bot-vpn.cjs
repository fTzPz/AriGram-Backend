"use strict";

// Synthetic Bot API fixture + the real authenticated browser UI.
// These numbers are test data, never deployed VPN prices or quotas.
const assert = require("node:assert/strict");
const path = require("node:path");

async function checkBotVpn({page, context, user, message, webhook, fixtureRequest,
                            expectText, returnToAccount, confirmVpnNode}) {
  await webhook(context, {update_id: 101, message: {...message, text: "/start"}});
  let phone = await fixtureRequest(context, "/__fixture/phone");
  const menu = phone.calls.at(-1)[1];
  assert.ok(menu.reply_markup.inline_keyboard.flat().some(button => button.text === "AriVPN"));
  await webhook(context, {update_id: 102, message: {...message, text: "/vpnplans"}});
  phone = await fixtureRequest(context, "/__fixture/phone");
  const button = phone.calls.at(-1)[1].reply_markup.inline_keyboard.flat()
    .find(button => button.text === "Fixture VPN");
  assert.ok(button && button.callback_data.length <= 64);
  const callback = update_id => ({update_id, callback_query: {
    id: `vpn-callback-${update_id}`, from: {id: user}, message, data: button.callback_data,
  }});
  await webhook(context, callback(103));
  phone = await fixtureRequest(context, "/__fixture/phone");
  const invoice = phone.invoice;
  assert.equal(invoice.prices[0].amount, 7);
  assert.ok(invoice.payload.startsWith("vpn:"));
  await webhook(context, callback(104));
  assert.equal((await fixtureRequest(context, "/__fixture/phone")).invoice.payload, invoice.payload);
  let purchases = await fixtureRequest(context, "/v1/vpn/purchases");
  assert.equal(purchases.orders.length, 1);
  assert.equal(purchases.environment, "telegram_test");
  const payment = {currency: "XTR", total_amount: 7, invoice_payload: invoice.payload};
  await webhook(context, {update_id: 105, pre_checkout_query: {id: "vpn-local-query", from: {id: user}, ...payment}});
  assert.equal((await fixtureRequest(context, "/__fixture/phone")).calls.at(-1)[1].ok, true);
  payment.telegram_payment_charge_id = "vpn-local-charge";
  const success = {update_id: 106, message: {...message, successful_payment: payment}};
  await webhook(context, success);
  await webhook(context, success);
  await webhook(context, {update_id: 107, message: {...message, successful_payment: payment}});
  purchases = await fixtureRequest(context, "/v1/vpn/purchases");
  assert.equal(purchases.orders.length, 1);
  assert.equal(purchases.orders[0].state, "paid");
  assert.equal(purchases.entitlement.profile_limit, 2);
  assert.equal(purchases.application, "pending");
  const previousLink = await page.locator("#vpn-access-link").inputValue();
  await returnToAccount(page);
  await expectText(page, "#status", "AriGram FREE");
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 2");
  await expectText(page, "#vpn-purchase-status", "Текущий период: 2 профилей");
  await expectText(page, "#vpn-purchase-status", "Ожидаем подтверждения узла.");
  assert.equal(await page.locator("#vpn-access-link").inputValue(), previousLink);
  await confirmVpnNode(context, 2);
  await page.locator("#vpn-access-refresh").click();
  await expectText(page, "#vpn-purchase-status", "Узел подтвердил применение права.");
  if (process.env.ARIGRAM_E2E_EVIDENCE) {
    await page.locator("#vpn-access-panel").screenshot({path: path.join(process.env.ARIGRAM_E2E_EVIDENCE,
      `bot-vpn-${process.env.ARIGRAM_E2E_LOGIN === "oidc" ? "oidc" : "popup"}.png`),
      mask: [page.locator("#vpn-access-link")], maskColor: "#24202d"});
  }
  await webhook(context, {update_id: 108, message: {...message, refunded_payment: payment}});
  await webhook(context, {update_id: 109, message: {...message, refunded_payment: payment}});
  await returnToAccount(page);
  await expectText(page, "#vpn-access-limit", "Лимит профилей устройств: 1");
  await expectText(page, "#vpn-purchase-status", "Отдельный VPN-период не активен.");
  assert.equal(await page.locator("#vpn-access-link").inputValue(), previousLink);
  await confirmVpnNode(context, 1);
  purchases = await fixtureRequest(context, "/v1/vpn/purchases");
  assert.equal(purchases.orders[0].state, "refunded");
  assert.equal(purchases.entitlement.active, false);
  console.log("AriVPN test bot passed: owner callbacks, one immutable invoice on repeated click, Stars purchase, duplicate delivery, separate Premium, pending/ACK, unchanged link expiry, refund and browser status.");
}

module.exports = {checkBotVpn};
