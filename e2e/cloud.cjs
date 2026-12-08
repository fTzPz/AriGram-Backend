const assert = require("node:assert/strict");

async function checkCloud({page, peer, context, peerContext, origin, expectText, exportAccount}) {
  const endpoint = origin + "/v1/cloud/settings";
  await expectText(page, "#cloud-status", "Настройки в Cloud отсутствуют.");
  await page.locator("#cloud-theme").selectOption("amoled");
  await page.locator("#cloud-save").click();
  assert.equal((await (await context.request.get(endpoint)).json()).revision, 0,
    "Cloud upload must require explicit consent");
  await page.locator("#cloud-consent").check();
  await page.locator("#cloud-favorites").selectOption("e2e-node");
  await page.locator("#cloud-save").click();
  await expectText(page, "#cloud-status", "Версия 1.");
  assert.equal(await page.locator("html").getAttribute("data-theme"), "amoled");
  assert.equal(await page.locator("html").evaluate(el => getComputedStyle(el).backgroundColor), "rgb(0, 0, 0)");

  // Create a local draft before changing the account from another browser session.
  await page.locator("#cloud-theme").selectOption("dark");
  await peer.locator("#cloud-refresh").click();
  await expectText(peer, "#cloud-status", "Версия 1.");
  assert.equal(await peer.locator("#cloud-theme").inputValue(), "amoled");
  await peer.locator("#cloud-theme").selectOption("light");
  await peer.locator("#cloud-save").click();
  await expectText(peer, "#cloud-status", "Версия 2.");
  await page.locator("#cloud-save").click();
  await expectText(page, "#cloud-status", "Настройки изменились на другом устройстве.");
  await page.locator("#cloud-refresh").click();
  await page.locator("#cloud-conflict").waitFor({state: "visible"});
  assert.equal(await page.locator("#cloud-theme").inputValue(), "dark");
  page.once("dialog", dialog => dialog.dismiss());
  await page.locator("#cloud-use-server").click();
  assert.equal(await page.locator("#cloud-theme").inputValue(), "dark");
  page.once("dialog", dialog => dialog.accept());
  await page.locator("#cloud-use-server").click();
  assert.equal(await page.locator("#cloud-theme").inputValue(), "light");
  assert.equal(await page.locator("html").getAttribute("data-theme"), "light");

  await page.locator("#cloud-accent").selectOption("teal");
  await page.locator("#cloud-text-size").selectOption("large");
  await peer.locator("#cloud-theme").selectOption("amoled");
  await peer.locator("#cloud-save").click();
  await expectText(peer, "#cloud-status", "Версия 3.");
  await page.locator("#cloud-save").click();
  await expectText(page, "#cloud-status", "Настройки изменились на другом устройстве.");
  await page.locator("#cloud-refresh").click();
  await page.locator("#cloud-conflict").waitFor({state: "visible"});
  page.once("dialog", dialog => dialog.accept());
  await page.locator("#cloud-use-draft").click();
  await expectText(page, "#cloud-status", "Версия 4.");
  const exported = await exportAccount(page);
  assert.equal(exported.cloud_preferences.preferences.accent, "teal");
  assert.deepEqual(exported.cloud_preferences.preferences.favorite_node_ids, ["e2e-node"]);
  assert.equal(exported.cloud_preferences.preferences.text_size, "large");

  // Network failure leaves the controls usable and the draft intact.
  await page.route(endpoint, async route => {
    if (route.request().method() === "PUT") return route.abort();
    return route.continue();
  }, {times: 1});
  await page.locator("#cloud-compact").check();
  await page.locator("#cloud-save").click();
  await expectText(page, "#cloud-status", "Изменение не подтверждено.");
  assert.equal(await page.locator("#cloud-compact").isChecked(), true);
  assert.equal(await page.locator("#cloud-save").isEnabled(), true);
  await page.locator("#cloud-save").click();
  await expectText(page, "#cloud-status", "Версия 5.");
  await peer.locator("#cloud-text-size").selectOption("larger");
  await page.locator("#cloud-pause").click();
  await expectText(page, "#cloud-status", "Синхронизация приостановлена.");
  assert.equal(await page.locator("#cloud-consent").isChecked(), false);
  await peer.locator("#cloud-refresh").click();
  await peer.locator("#cloud-conflict").waitFor({state: "visible"});
  assert.equal(await peer.locator("#cloud-text-size").inputValue(), "larger");
  assert.equal(await peer.locator("#cloud-consent").isChecked(), false,
    "A retained draft must not inherit consent after another device pauses Cloud");
  await peer.locator("#cloud-use-draft").click();
  assert.equal((await (await context.request.get(endpoint)).json()).enabled, false);
  await peer.locator("#cloud-consent").check();
  const stale = await peerContext.request.put(endpoint, {data: {
    revision: 3, consent: true, preferences: exported.cloud_preferences.preferences,
  }});
  assert.equal(stale.status(), 409, "An old device must not undo the pause");
  page.once("dialog", dialog => dialog.accept());
  await page.locator("#cloud-delete").click();
  await expectText(page, "#cloud-status", "Настройки в Cloud отсутствуют.");
  await peer.locator("#cloud-refresh").click();
  await peer.locator("#cloud-conflict").waitFor({state: "visible"});
  await peer.locator("#cloud-consent:not(:checked)").waitFor();
  assert.equal(await peer.locator("#cloud-consent").isChecked(), false,
    "A remote deletion invalidates even a draft consent given before that deletion");
  assert.equal((await exportAccount(page)).cloud_preferences.preferences, null);
  assert.equal((await peerContext.request.put(endpoint, {data: {
    revision: 5, consent: true, preferences: exported.cloud_preferences.preferences,
  }})).status(), 409, "A deleted Cloud document must not be resurrected by an offline write");
  console.log("AriGram Cloud passed: explicit consent, actual themes, two-session sync, conflicts with retained draft, explicit resolution, export, network retry, pause and deletion tombstone.");
}

module.exports = {checkCloud};
