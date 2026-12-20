"use strict";

const vpnAccess = id => document.getElementById(id);
const vpnAccessStateNames = {
  pending: "Ждём подтверждения серверов",
  ready: "Доступ настроен на серверах",
  expired: "Срок VPN-ссылки истёк",
  quota_limited: "Устройство вне лимита текущего тарифа",
  plan_unavailable: "Для текущего тарифа нет доступных узлов",
  revocation_pending: "Отзыв доступа выполняется",
  revoked: "Доступ отозван",
};
let vpnAccessBusy = false;
let vpnAccessRequest = 0;
let vpnAccessLinkDevice = null;
let vpnPairingCode = "";

function clearVpnAccessLink() {
  vpnAccessLinkDevice = null;
  vpnAccess("vpn-access-link").value = "";
  vpnAccess("vpn-access-link-status").textContent = "";
  vpnAccess("vpn-access-link-panel").hidden = true;
}

function setVpnAccessBusy(busy) {
  vpnAccessBusy = busy;
  for (const control of vpnAccess("vpn-access-panel").querySelectorAll("button, input, select")) {
    control.disabled = busy;
  }
}

function vpnAccessError(error) {
  if (error.status === 401) return "Сеанс истёк. Войди в аккаунт снова.";
  if (error.status === 403 || error.status === 409 || error.status === 429) {
    return "Действие недоступно. Обнови состояние и проверь лимит устройств.";
  }
  if (error.status === 422) return "Проверь название устройства и выбранную платформу.";
  if (error.status === 503) return "Сеть AriVPN пока не готова. Подписка станет доступна после настройки серверов.";
  return "Не удалось подтвердить действие. Проверь соединение и обнови состояние.";
}

function vpnPairingError(error) {
  if (error.status === 404 || error.status === 422) return "Код неверный, истёк или уже использован.";
  return vpnAccessError(error);
}

function resetVpnPairing() {
  vpnPairingCode = "";
  vpnAccess("vpn-pairing-approve").hidden = true;
  vpnAccess("vpn-pairing-status").textContent = "";
}

function vpnPairingAction(action) {
  void vpnAccessAction(async () => {
    try {
      await action();
    } catch (error) {
      resetVpnPairing();
      vpnAccess("vpn-pairing-status").textContent = vpnPairingError(error);
    }
  });
}

async function vpnAccessAction(action) {
  if (vpnAccessBusy) return;
  setVpnAccessBusy(true);
  vpnAccess("vpn-access-status").textContent = "";
  try {
    await action();
  } catch (error) {
    vpnAccess("vpn-access-status").textContent = vpnAccessError(error);
  } finally {
    setVpnAccessBusy(false);
  }
}

function renderVpnAccessDevices(data) {
  vpnAccess("vpn-access-limit").textContent = data.configured && data.limit === null
    ? "Founder · без тарифного лимита профилей" : "Лимит профилей устройств: " + data.limit;
  vpnAccess("vpn-access-create").hidden = !data.configured;
  const pairing = vpnAccess("vpn-pairing");
  const revealPairing = pairing.hidden && data.configured && location.hash === "#vpn-pairing";
  pairing.hidden = !data.configured;
  if (revealPairing) pairing.scrollIntoView();
  const rows = data.devices.map(device => {
    const row = document.createElement("li");
    row.dataset.deviceId = device.id;
    const name = document.createElement("strong");
    name.textContent = device.name;
    const status = document.createElement("p");
    status.textContent = vpnAccessStateNames[device.state] || "Обнови состояние устройства";
    if (device.state === "ready") status.textContent += " · узлов: " + device.ready_nodes;
    row.append(name, status);
    if (device.native_subscription_expires_at) {
      const nativeExpiry = document.createElement("p");
      const expiresAt = new Date(device.native_subscription_expires_at * 1000).toLocaleString("ru-RU");
      nativeExpiry.textContent = "Срок доступа в приложении AriVPN до " + expiresAt + ".";
      row.append(nativeExpiry);
    }
    const expiry = document.createElement("p");
    expiry.dataset.vpnLinkExpiry = "";
    expiry.textContent = device.has_subscription_link
      ? "Срок VPN-ссылки: до " + new Date(device.subscription_expires_at * 1000).toLocaleString("ru-RU") + ". Отдельно от Premium."
      : "VPN-ссылка ещё не создана. Её срок — 30 дней, отдельно от Premium.";
    row.append(expiry);
    if (!["revoked", "revocation_pending"].includes(device.state)) {
      const rename = document.createElement("details");
      const toggle = document.createElement("summary");
      toggle.textContent = "Переименовать";
      const form = document.createElement("form");
      const label = document.createElement("label");
      label.textContent = "Новое имя устройства";
      const input = document.createElement("input");
      input.type = "text";
      input.required = true;
      input.maxLength = 64;
      input.value = device.name;
      input.disabled = vpnAccessBusy;
      label.append(input);
      const save = document.createElement("button");
      save.textContent = "Сохранить имя";
      save.disabled = vpnAccessBusy;
      form.append(label, save);
      form.addEventListener("submit", event => {
        event.preventDefault();
        const newName = input.value.trim();
        if (!newName) return;
        void vpnAccessAction(async () => {
          const updated = await toolRequest(`/v1/vpn/devices/${device.id}`, "PATCH", {name: newName});
          name.textContent = updated.name;
          input.value = updated.name;
          rename.open = false;
        });
      });
      rename.append(toggle, form);
      row.append(rename);
      if (device.can_issue_link) {
        const issue = document.createElement("button");
        issue.type = "button";
        issue.textContent = device.has_subscription_link ? "Обновить ссылку" : "Создать ссылку";
        issue.disabled = vpnAccessBusy;
        const requestLink = reset => {
          if (reset && !window.confirm("Сменить ссылку и ключи этого профиля? Ранее загруженные настройки перестанут действовать после синхронизации узлов. Потребуется повторный импорт. При потере телефона отзови устройство целиком.")) return;
          if (!reset && device.has_subscription_link && !window.confirm("Заменить прежнюю ссылку подписки? Для обновления списка серверов на устройстве потребуется новая ссылка.")) return;
          void vpnAccessAction(async () => {
            clearVpnAccessLink();
            const data = await toolRequest(`/v1/vpn/devices/${device.id}/${reset ? "reset-profiles" : (device.has_subscription_link || device.native_subscription_expires_at) ? "subscription-link" : "activate"}`, "POST", {});
            if (data.state === "pending" && !data.url) {
              await refreshVpnAccessDevices();
              vpnAccess("vpn-access-status").textContent = "Узел ещё не подтвердил профиль. Через 15 секунд нажмите «Создать ссылку» ещё раз. Резерв действует 10 минут.";
              return;
            }
            const url = new URL(data.url);
            if (url.protocol !== "https:" || url.origin !== location.origin || url.hash ||
                !/^\/v1\/vpn\/sub\/[A-Za-z0-9_-]{43}$/.test(url.pathname) ||
                [...url.searchParams].some(([key, value]) => key !== "format" || value !== "vless")) {
              throw new Error("Unexpected subscription address");
            }
            vpnAccessLinkDevice = device.id;
            vpnAccess("vpn-access-link").value = url.href;
            vpnAccess("vpn-access-link-panel").hidden = false;
            vpnAccess("vpn-access-link-status").textContent = "Ссылка показана только сейчас. Срок VPN-ссылки: до " +
              new Date(data.expires_at * 1000).toLocaleString("ru-RU") + ". Отдельно от срока Premium.";
            await refreshVpnAccessDevices();
          });
        };
        issue.onclick = () => requestLink(false);
        row.append(issue);
        if (device.has_subscription_link) {
          const reset = document.createElement("button");
          reset.type = "button";
          reset.textContent = "Сменить ключи профиля";
          reset.disabled = vpnAccessBusy;
          reset.onclick = () => requestLink(true);
          row.append(reset);
        }
      }
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.textContent = "Отозвать устройство";
      revoke.disabled = vpnAccessBusy;
      revoke.onclick = () => {
        if (!window.confirm("Отозвать VPN-доступ этого устройства? Ссылка перестанет работать сразу, а подключение будет прекращено после синхронизации серверов.")) return;
        void vpnAccessAction(async () => {
          await toolRequest(`/v1/vpn/devices/${device.id}`, "DELETE");
          if (vpnAccessLinkDevice === device.id) clearVpnAccessLink();
          await refreshVpnAccessDevices();
          vpnAccess("vpn-access-status").textContent = "Отзыв запрошен. Обнови состояние, чтобы проверить подтверждение серверов.";
        });
      };
      row.append(revoke);
    }
    return row;
  });
  vpnAccess("vpn-access-devices").replaceChildren(...rows);
  if (!rows.length) {
    const empty = document.createElement("li");
    empty.textContent = "Устройства ещё не добавлены.";
    vpnAccess("vpn-access-devices").append(empty);
  }
}

async function refreshVpnAccessDevices() {
  const sequence = ++vpnAccessRequest;
  void refreshVpnPurchases(sequence);
  try {
    const data = await toolRequest("/v1/vpn/devices");
    if (sequence !== vpnAccessRequest) return;
    renderVpnAccessDevices(data);
  } catch (error) {
    if (sequence !== vpnAccessRequest) return;
    if (error.status === 401 || error.status === 503) {
      vpnAccess("vpn-access-create").hidden = true;
      vpnAccess("vpn-pairing").hidden = true;
      vpnAccess("vpn-pairing-code").value = "";
      resetVpnPairing();
      vpnAccess("vpn-access-devices").replaceChildren();
      vpnAccess("vpn-access-limit").textContent = "";
      clearVpnAccessLink();
    }
    vpnAccess("vpn-access-status").textContent = vpnAccessError(error);
  }
}

async function refreshVpnPurchases(sequence) {
  const field = vpnAccess("vpn-purchase-status");
  try {
    const data = await toolRequest("/v1/vpn/purchases");
    if (sequence !== vpnAccessRequest) return;
    const entitlement = data.entitlement;
    field.hidden = !data.configured && !data.orders.length;
    const date = value => new Date(value * 1000).toLocaleString("ru-RU");
    const labels = {
      scheduled: "Оплаченный период ещё не начался.", inactive: "Отдельный VPN-период не активен.",
      unconfigured: "Узлы временно не настроены; оплата сохранена.",
      awaiting_device: "Добавь профиль или войди в клиент AriVPN.",
      awaiting_link: "Выдай ссылку профилю или войди в клиент AriVPN.",
      ready: "Узел подтвердил применение права.", pending: "Ожидаем подтверждения узла.",
      failed: "Узел не подтвердил готовность. Обратись в поддержку; оплата сохранена.",
    };
    let text = "Отдельный AriVPN · тестовая среда. ";
    if (entitlement.active) {
      text += `Текущий период: ${entitlement.profile_limit} профилей до ${date(entitlement.transition_at)}. `;
      if (entitlement.expires_at !== entitlement.transition_at) {
        text += `Все оплаченные периоды до ${date(entitlement.expires_at)}. `;
      }
    } else if (entitlement.next_starts_at) {
      text += `Следующий оплаченный период с ${date(entitlement.next_starts_at)}. `;
    }
    text += labels[data.application] || "Обнови состояние.";
    field.textContent = text;
  } catch (error) {
    if (sequence !== vpnAccessRequest) return;
    field.textContent = error.status === 401 ? "" : "Не удалось обновить состояние отдельной VPN-оплаты.";
    field.hidden = error.status === 401;
  }
}

vpnAccess("vpn-pairing-code").addEventListener("input", resetVpnPairing);

vpnAccess("vpn-pairing-form").addEventListener("submit", event => {
  event.preventDefault();
  const code = vpnAccess("vpn-pairing-code").value.trim().toUpperCase();
  resetVpnPairing();
  vpnPairingAction(async () => {
    const device = await toolRequest("/v1/vpn/pairings/inspect", "POST", {code});
    const platform = device.platform === "android" ? "Android" : "Windows";
    vpnAccess("vpn-pairing-status").textContent = `Разрешить доступ устройству «${device.name}» (${platform}) для аккаунта Telegram ${device.telegram_id}?`;
    vpnPairingCode = code;
    vpnAccess("vpn-pairing-approve").hidden = false;
  });
});

vpnAccess("vpn-pairing-approve").addEventListener("click", () => {
  if (!vpnPairingCode) return;
  vpnPairingAction(async () => {
    await toolRequest("/v1/vpn/pairings/approve", "POST", {code: vpnPairingCode});
    vpnAccess("vpn-pairing-code").value = "";
    resetVpnPairing();
    vpnAccess("vpn-pairing-status").textContent = "Доступ разрешён. Продолжи в приложении AriVPN.";
  });
});

vpnAccess("vpn-access-create").addEventListener("submit", event => {
  event.preventDefault();
  const form = event.currentTarget;
  const input = {name: form.elements.name.value.trim(), platform: form.elements.platform.value};
  if (!input.name) return;
  void vpnAccessAction(async () => {
    await toolRequest("/v1/vpn/devices", "POST", input);
    form.reset();
    await refreshVpnAccessDevices();
  });
});

vpnAccess("vpn-access-refresh").addEventListener("click", () => {
  void vpnAccessAction(refreshVpnAccessDevices);
});

vpnAccess("vpn-access-copy").addEventListener("click", async () => {
  const field = vpnAccess("vpn-access-link");
  if (!field.value) return;
  try {
    await navigator.clipboard.writeText(field.value);
    vpnAccess("vpn-access-link-status").textContent = "Ссылка скопирована. Добавь её в свой VPN-клиент.";
  } catch {
    field.focus();
    field.select();
    vpnAccess("vpn-access-link-status").textContent = "Скопируй выделенную ссылку вручную.";
  }
});

function showVpnAccount() {
  vpnAccess("vpn-access-panel").hidden = false;
  void refreshVpnAccessDevices();
}
