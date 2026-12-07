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
  loadTickets().catch(() => { supportStatus.textContent = "История обращений недоступна."; });
  statusText.textContent = account.role === "FOUNDER"
    ? "Founder & Developer · Lifetime Premium · 0 · Бессрочно"
    : "AriGram " + account.plan;
}

const LOGIN_CHALLENGE_MAX_AGE_MS = 240000;
let loginChallenge = null;
let loginAttempt = 0;

function loginFailureMessage(status, detail) {
  if (status === 503) return "Сервис подтверждения Telegram временно недоступен. Повторите позже. (503)";
  if (status === 401 && detail === "Session or login challenge required") {
    return "Браузер не передал данные проверки входа. Откройте кабинет в обычном браузере с разрешёнными cookies и повторите. (401)";
  }
  if (status === 401 && detail === "Login challenge expired or already used") {
    return "Время подтверждения истекло или запрос уже использован. Начните вход заново. (401)";
  }
  if (status === 401) return "Сервер не смог проверить подтверждение Telegram. Повторите вход; если ошибка сохраняется, сообщите поддержке код LOGIN_VERIFY_401.";
  return "Не удалось подтвердить вход. Код HTTP: " + status + ". Повторите попытку.";
}

async function prepareLogin(message = "Войдите, чтобы проверить подписку.") {
  loginChallenge = null;
  login.hidden = false;
  login.disabled = true;
  login.textContent = "Войти через Telegram";
  statusText.textContent = "Подготовка входа…";
  try {
    if (!window.Telegram?.Login?.auth) {
      statusText.textContent = "Не загрузился модуль Telegram Login. Обновите страницу и проверьте доступность oauth.telegram.org.";
      return;
    }
    const response = await api("/v1/login/challenge", {});
    if (!response.ok) {
      statusText.textContent = "Не удалось подготовить вход. Код HTTP: " + response.status + ".";
      return;
    }
    const challenge = await response.json();
    if (!Number.isSafeInteger(Number(challenge.client_id)) || Number(challenge.client_id) <= 0 ||
        typeof challenge.nonce !== "string" || !challenge.nonce) {
      statusText.textContent = "Некорректная конфигурация Telegram Login. Обратитесь в поддержку.";
      return;
    }
    loginChallenge = { ...challenge, preparedAt: Date.now() };
    statusText.textContent = message;
  } catch {
    statusText.textContent = "Не удалось связаться с AriGram. Проверьте соединение и повторите.";
  } finally {
    login.disabled = false;
  }
}

login.onclick = () => {
  // A fresh challenge is prepared before the click so the popup opens within
  // the user gesture. A stale/consumed challenge requires a second click.
  const challenge = loginChallenge;
  if (!challenge || Date.now() - challenge.preparedAt >= LOGIN_CHALLENGE_MAX_AGE_MS) {
    loginAttempt += 1;
    void prepareLogin("Новый запрос готов. Нажмите «Войти через Telegram».");
    return;
  }
  loginChallenge = null;
  const attempt = ++loginAttempt;
  login.textContent = "Начать вход заново";
  statusText.textContent = "Подтвердите вход в Telegram и вернитесь в этот браузер.";
  try {
    window.Telegram.Login.auth(
      {client_id: Number(challenge.client_id), scope: ["profile"], nonce: challenge.nonce, lang: "ru"},
      async (data) => {
        if (attempt !== loginAttempt) return;
        // Accept at most one callback for this attempt.
        loginAttempt += 1;
        login.disabled = true;
        if (!data?.id_token) {
          await prepareLogin("Telegram не завершил вход. Повторите попытку и разрешите всплывающее окно.");
          return;
        }
        try {
          const verified = await api("/v1/login/telegram", {id_token: data.id_token});
          if (verified.ok) {
            showAccount(await verified.json());
            return;
          }
          // Display only allowlisted diagnostic text, never raw token or provider errors.
          const body = await verified.json().catch(() => ({}));
          await prepareLogin(loginFailureMessage(verified.status, body?.detail));
        } catch {
          await prepareLogin("Не удалось получить подтверждение от сервера. Проверьте соединение и повторите.");
        }
      },
    );
  } catch {
    if (attempt === loginAttempt) {
      loginAttempt += 1;
      void prepareLogin("Не удалось открыть окно Telegram. Разрешите всплывающие окна и повторите.");
    }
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
