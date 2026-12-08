const assert = require("node:assert/strict");
const crypto = require("node:crypto");

async function checkNativeCloud({page, context, native, token, origin, expectText}) {
  const before = await (await context.request.get(origin + "/v1/cloud/settings")).json();
  const cloud = crypto.randomBytes(32).toString("base64url");
  const headers = {Authorization: `Bearer ${cloud}`};
  const prefix = origin + "/v1/cloud/native";
  const start = await native.request.post(prefix + "/requests", {
    headers: {Authorization: `Bearer ${token}`},
    data: {token_digest: crypto.createHash("sha256").update(cloud).digest("hex")},
  });
  assert.equal(start.status(), 201);
  const request = await start.json();
  await page.goto(request.verification_url);
  await page.locator("#cloud-native-code").fill(request.code.toLowerCase());
  await page.locator("#cloud-native-inspect").click();
  await expectText(page, "#cloud-native-device", "AriVPN Windows <fixture>");
  assert.equal(await page.locator("#cloud-native-device fixture").count(), 0);
  assert.equal(await page.locator("#cloud-native-approve").isEnabled(), false);
  assert.equal((await native.request.get(prefix + "/settings", {headers})).status(), 401);
  await page.locator("#cloud-native-consent").check();
  await page.locator("#cloud-native-approve").click();
  await expectText(page, "#cloud-native-status", "Разрешение Cloud выдано.");
  assert.equal((await native.request.get(prefix + "/access", {headers})).status(), 200);
  const read = await native.request.get(prefix + "/settings", {headers});
  assert.equal(read.status(), 200);
  assert.equal((await read.json()).enabled, before.enabled, "Grant cannot enable/resume Cloud");
  assert.equal((await read.json()).revision, before.revision);
  assert.equal((await native.request.get(prefix + "/settings", {headers: {Authorization: `Bearer ${token}`}})).status(), 401);
  const row = page.locator("#cloud-native-grants li").filter({hasText: "AriVPN Windows <fixture>"});
  await row.waitFor();
  page.once("dialog", dialog => dialog.accept());
  await row.getByRole("button", {name: "Отозвать Cloud", exact: true}).click();
  await expectText(page, "#cloud-native-status", "Разрешение Cloud отозвано.");
  assert.equal((await native.request.get(prefix + "/settings", {headers})).status(), 401);
  assert.equal((await native.request.get(origin + "/v1/vpn/native/subscription", {headers: {Authorization: `Bearer ${token}`}})).status(), 200);
  console.log("Native Cloud browser consent passed: owner-bound device preview, explicit checkbox, no implicit global consent, separate capability, web revoke preserves VPN.");
}
module.exports = {checkNativeCloud};
