const statusText = document.querySelector("#status");
const login = document.querySelector("#login");
const logout = document.querySelector("#logout");
const mfa = document.querySelector("#mfa");
const summary = document.querySelector("#summary");
const redeem = document.querySelector("#redeem");
const newPromo = document.querySelector("#new-promo");
const newPromoResult = document.querySelector("#new-promo-result");
const supportPanel = document.querySelector("#support");
const ticketForm = document.querySelector("#new-ticket");
const ticketHistory = document.querySelector("#ticket-history");
const supportStatus = document.querySelector("#support-status");
const controlSupport = document.querySelector("#control-support");
const ticketQueue = document.querySelector("#ticket-queue");
const queueStatus = document.querySelector("#queue-status");
const ticketStates = {OPEN: "Открыто", ANSWERED: "Есть ответ", CLOSED: "Закрыто"};
const controlVpn = document.querySelector("#control-vpn");
const vpnNodes = document.querySelector("#vpn-nodes");
const vpnStatus = document.querySelector("#vpn-status");
const vpnStates = {READY: "Интерфейс готов", DOWN: "Интерфейс недоступен", UNKNOWN: "Нет свежего отчёта"};

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body),
  };
  return await fetch(path, options);
}

function showAccount(account) {
  login.hidden = true;
  logout.hidden = false;
  document.querySelector("#export").hidden = false;
  mfa.hidden = account.role !== "FOUNDER";
  redeem.hidden = account.role === "FOUNDER";
  supportPanel.hidden = false;
  document.querySelector("#shield").hidden = false;
  void refreshShield();
  loadTickets().catch(() => { supportStatus.textContent = "История обращений недоступна."; });
  statusText.textContent = account.role === "FOUNDER"
    ? "Founder & Developer · Lifetime Premium · 0 · Бессрочно"
    : "AriGram " + account.plan;
}

async function prepareLogin() {
  const response = await api("/v1/login/challenge", {});
  if (!response.ok || !window.Telegram?.Login) {
    statusText.textContent = "Вход через Telegram сейчас недоступен.";
    return;
  }
  const challenge = await response.json();
  login.hidden = false;
  statusText.textContent = "Войдите, чтобы проверить подписку.";
  login.onclick = () => window.Telegram.Login.auth(
    {client_id: Number(challenge.client_id), scope: ["profile"], nonce: challenge.nonce},
    async (data) => {
      if (!data?.id_token) return;
      const verified = await api("/v1/login/telegram", {id_token: data.id_token});
      if (verified.ok) {
        showAccount(await verified.json());
      } else {
        await prepareLogin();
        statusText.textContent = "Вход не подтверждён. Повторите попытку.";
      }
    },
  );
}

async function refreshShield() {
  const output = document.querySelector("#shield-status");
  try {
    const response = await api("/v1/privacy/sessions");
    if (!response.ok) throw new Error();
    const data = await response.json();
    output.textContent = "Другие активные сеансы AriGram: " + data.other_sessions;
  } catch {
    output.textContent = "Состояние сеансов сейчас недоступно.";
  }
}

document.querySelector("#shield-refresh").onclick = refreshShield;
document.querySelector("#shield-revoke").onclick = async () => {
  if (!window.confirm("Завершить все другие сеансы AriGram? Текущий сеанс останется активным.")) return;
  const button = document.querySelector("#shield-revoke");
  button.disabled = true;
  try {
    const response = await api("/v1/privacy/sessions/revoke-others", {});
    if (!response.ok) throw new Error();
    await refreshShield();
  } catch {
    document.querySelector("#shield-status").textContent = "Не удалось завершить сеансы.";
  } finally {
    button.disabled = false;
  }
};

logout.addEventListener("click", async () => {
  await api("/v1/logout", {});
  location.reload();
});

mfa.addEventListener("submit", async (event) => {
  event.preventDefault();
  const result = await api("/v1/control/elevate", {code: mfa.elements.code.value});
  mfa.reset();
  if (!result.ok) {
    statusText.textContent = "Код не принят.";
    return;
  }
  const stats = await api("/v1/control/summary");
  if (!stats.ok) return;
  const data = await stats.json();
  const fields = {
    "Подтверждённые аккаунты": data.verified_accounts,
    "Тестовые платежи": data.telegram_test_ledger.payments,
    "Тестовые возвраты": data.telegram_test_ledger.refunds,
    "Тестовые XTR после возвратов": data.telegram_test_ledger.unrefunded_xtr,
  };
  summary.replaceChildren();
  for (const [label, value] of Object.entries(fields)) {
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = value;
    summary.append(term, detail);
  }
  summary.hidden = false;
  newPromo.hidden = false;
  controlSupport.hidden = false;
  controlVpn.hidden = false;
  await Promise.all([loadQueue(), loadVpnNodes()]);
  statusText.textContent = "AriGram Control";
});

redeem.addEventListener("submit", async (event) => {
  event.preventDefault();
  const response = await api("/v1/promos/redeem", {code: redeem.elements.promo.value.trim()});
  if (response.ok) {
    redeem.reset();
    showAccount(await response.json());
  } else {
    statusText.textContent = "Промокод недоступен.";
  }
});

newPromo.addEventListener("submit", async (event) => {
  event.preventDefault();
  const parameters = Object.fromEntries([...new FormData(newPromo)].map(
    ([key, value]) => [key, Number(value)],
  ));
  const response = await api("/v1/control/promos", parameters);
  newPromoResult.textContent = response.ok
    ? (await response.json()).code
    : "Промокод не создан. Проверьте параметры и срок административной сессии.";
});

function ticketItem(ticket) {
  const item = document.createElement("li");
  const title = document.createElement("strong");
  const category = [...ticketForm.elements.category.options].find(option => option.value === ticket.category);
  title.textContent = `#${ticket.id} · ${category?.textContent ?? ticket.category} · ${ticketStates[ticket.status]}`;
  const description = document.createElement("p");
  description.textContent = ticket.description;
  item.append(title, description);
  if (ticket.reply) {
    const reply = document.createElement("p");
    reply.textContent = "Ответ поддержки — " + ticket.reply;
    item.append(reply);
  }
  return item;
}

async function loadTickets() {
  const response = await api("/v1/support/tickets");
  if (!response.ok) {
    supportStatus.textContent = "История обращений недоступна.";
    return;
  }
  const tickets = await response.json();
  ticketHistory.replaceChildren();
  for (const ticket of tickets) {
    const item = ticketItem(ticket);
    if (ticket.status !== "CLOSED") {
      const close = document.createElement("button");
      close.textContent = "Закрыть обращение";
      close.onclick = async () => {
        close.disabled = true;
        try {
          const result = await api(`/v1/support/tickets/${ticket.id}/close`, {});
          if (!result.ok) throw new Error();
          await loadTickets();
          supportStatus.textContent = "Обращение закрыто.";
        } catch {
          supportStatus.textContent = "Не удалось закрыть обращение.";
          close.disabled = false;
        }
      };
      item.append(close);
    }
    ticketHistory.append(item);
  }
}

ticketForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = ticketForm.querySelector("button");
  button.disabled = true;
  try {
    const response = await api("/v1/support/tickets", Object.fromEntries(new FormData(ticketForm)));
    if (response.status === 429) {
      supportStatus.textContent = "Дневной лимит обращений исчерпан.";
    } else if (response.ok) {
      ticketForm.reset();
      await loadTickets();
      supportStatus.textContent = "Обращение отправлено.";
    } else {
      supportStatus.textContent = "Проверьте текст обращения и статус входа.";
    }
  } catch {
    supportStatus.textContent = "Сервис поддержки сейчас недоступен.";
  } finally {
    button.disabled = false;
  }
});

async function loadQueue() {
  const response = await api("/v1/control/support");
  if (!response.ok) {
    ticketQueue.replaceChildren();
    queueStatus.textContent = "Повторите вход в AriGram Control.";
    return;
  }
  const tickets = await response.json();
  queueStatus.textContent = tickets.length ? "" : "Открытых обращений нет.";
  ticketQueue.replaceChildren();
  for (const ticket of tickets) {
    const item = ticketItem(ticket);
    const form = document.createElement("form");
    const input = document.createElement("textarea");
    input.setAttribute("aria-label", `Ответ на обращение #${ticket.id}`);
    input.required = true;
    input.minLength = 10;
    input.maxLength = 2000;
    const submit = document.createElement("button");
    submit.textContent = "Отправить ответ";
    form.append(input, submit);
    form.onsubmit = async (event) => {
      event.preventDefault();
      submit.disabled = true;
      try {
        const reply = await api(`/v1/control/support/${ticket.id}/reply`, {message: input.value});
        if (!reply.ok) throw new Error();
        await loadQueue();
      } catch {
        queueStatus.textContent = "Ответ не отправлен. Обновите очередь и проверьте срок административной сессии.";
        submit.disabled = false;
      }
    };
    item.append(form);
    ticketQueue.append(item);
  }
}

document.querySelector("#refresh-queue").onclick = () => {
  loadQueue().catch(() => { queueStatus.textContent = "Очередь сейчас недоступна."; });
};

async function loadVpnNodes() {
  try {
    const response = await api("/v1/control/vpn");
    if (!response.ok) {
      vpnNodes.replaceChildren();
      vpnStatus.textContent = "Повторите вход в AriGram Control.";
      return;
    }
    const {servers} = await response.json();
    vpnNodes.replaceChildren();
    vpnStatus.textContent = servers.length ? "" : "В каталоге пока нет настроенных узлов.";
    for (const server of servers) {
      const item = document.createElement("li");
      const label = document.createElement("strong");
      const pool = server.pool === "EUROPE" ? "Europe" : "Mobile";
      label.textContent = `${server.id} · ${pool} · ${server.country}`;
      const details = document.createElement("p");
      details.textContent = vpnStates[server.state];
      if (server.load_percent !== null) {
        details.textContent += ` · нагрузка ${server.load_percent}%`;
      }
      item.append(label, details);
      vpnNodes.append(item);
    }
  } catch {
    vpnStatus.textContent = "Статус узлов сейчас недоступен.";
  }
}

document.querySelector("#refresh-vpn").onclick = loadVpnNodes;

(async () => {
  const response = await api("/v1/subscription");
  if (response.ok) showAccount(await response.json());
  else await prepareLogin();
})().catch(() => { statusText.textContent = "Сервис сейчас недоступен."; });
