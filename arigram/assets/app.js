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
const vpnPoolNames = {
  EUROPE: "Europe",
  MOBILE: "Mobile",
  AMERICAS: "Americas",
  ASIA_PACIFIC: "Asia-Pacific",
};
const rubPanel = document.querySelector("#rub-checkout");
const rubPrice = document.querySelector("#rub-price");
const rubOffer = document.querySelector("#rub-offer");
const rubPay = document.querySelector("#rub-pay");
const rubRefresh = document.querySelector("#rub-refresh");
const rubStatus = document.querySelector("#rub-status");
const trialStart = document.querySelector("#trial-start");
const trialFeedback = document.querySelector("#trial-feedback");
const rubCurrency = new Intl.NumberFormat("ru-RU", {style: "currency", currency: "RUB"});
const rubOrderLabels = {
  creating: "Создаётся заказ. Повторите переход к оплате, если окно ЮKassa не открылось.",
  pending: "Ожидаем подтверждения оплаты.",
  succeeded: "Тестовая оплата подтверждена.",
  canceled: "Оплата отменена.",
  expired: "Срок создания заказа истёк. Можно начать заново.",
  refunded: "Полный возврат подтверждён.",
};
let rubOrderId = null;
let rubQuote = null;
let rubCurrentOrder = null;
let rubBusy = false;
let telegramScript = null;
let accountAccessRequest = 0;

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
  showAccountTools();
  mfa.hidden = account.role !== "FOUNDER";
  redeem.hidden = account.role === "FOUNDER";
  supportPanel.hidden = false;
  loadTickets().catch(() => { supportStatus.textContent = "История обращений недоступна."; });
  showSubscription(account);
  if (account.role !== "FOUNDER") loadRubCheckout().catch(() => {
    rubStatus.textContent = "Не удалось загрузить тестовую оплату.";
  });
}

function showSubscription(account) {
  trialStart.hidden = !account.trial?.available;
  if (account.role === "FOUNDER") {
    statusText.textContent = "Founder & Developer · Lifetime Premium · 0 · Бессрочно";
    return;
  }
  statusText.textContent = "AriGram " + account.plan;
  if (account.trial?.active && account.trial.expires_at === account.expires_at) {
    statusText.textContent += " · Пробный доступ до " + new Date(account.trial.expires_at * 1000).toLocaleString("ru-RU");
    return;
  }
  if (account.expires_at) {
    const expiry = new Date(account.expires_at * 1000).toLocaleString("ru-RU");
    statusText.textContent += account.plan === "PREMIUM" ? " · Premium до " + expiry : " · Срок Premium завершён: " + expiry;
  }
}

trialStart.addEventListener("click", async () => {
  trialStart.disabled = true;
  trialFeedback.textContent = "";
  try {
    const response = await api("/v1/subscription/trial", {});
    if (response.status === 409) {
      trialFeedback.textContent = "Пробный доступ уже использован или сейчас действует Premium.";
      await refreshAccountAccess();
      return;
    }
    if (!response.ok) throw new Error();
    ++accountAccessRequest;
    showSubscription(await response.json());
  } catch {
    trialFeedback.textContent = "Не удалось включить пробный доступ. Проверьте соединение и повторите.";
  } finally {
    trialStart.disabled = false;
  }
});

async function refreshAccountAccess() {
  const sequence = ++accountAccessRequest;
  try {
    const response = await api("/v1/subscription");
    if (!response.ok) throw new Error();
    const account = await response.json();
    if (sequence !== accountAccessRequest) return;
    showSubscription(account);
    await refreshVpnAccessDevices();
  } catch {
    if (sequence === accountAccessRequest) {
      statusText.textContent = "Не удалось обновить статус подписки. Повтори проверку.";
    }
  }
}

function refreshReturnedAccount() {
  if (logout.hidden || document.visibilityState !== "visible") return;
  void refreshAccountAccess();
  void showStarsHistory();
}

window.addEventListener("focus", refreshReturnedAccount);
document.addEventListener("visibilitychange", refreshReturnedAccount);

function rubOrderIsOpen() {
  return rubCurrentOrder && ["creating", "pending"].includes(rubCurrentOrder.status);
}

function rubOfferLabel(offer) {
  return `${offer.duration_days} дней за ${rubCurrency.format(offer.amount_kopecks / 100)}`;
}

function setRubBusy(busy) {
  rubBusy = busy;
  rubPay.disabled = busy;
  rubRefresh.disabled = busy;
  rubOffer.disabled = busy || Boolean(rubOrderIsOpen());
}

function showRubPrice() {
  const offer = rubOrderIsOpen() ? rubCurrentOrder
    : rubQuote.offers.find(item => item.id === rubOffer.value);
  rubPrice.textContent = rubOfferLabel(offer);
}

function showRubOrder(order) {
  rubCurrentOrder = order;
  rubOrderId = order?.id ?? null;
  const open = rubOrderIsOpen();
  const previousOffer = rubOffer.value;
  rubOffer.replaceChildren(...rubQuote.offers.map(offer => new Option(rubOfferLabel(offer), offer.id)));
  if (open) {
    // Keep an old order's exact terms visible even if the shop price changed.
    rubOffer.add(new Option(`${rubOfferLabel(order)} · текущий заказ`, "current_order"));
    rubOffer.value = "current_order";
  } else {
    rubOffer.value = rubQuote.offers.some(offer => offer.id === previousOffer)
      ? previousOffer : rubQuote.default_offer_id;
  }
  showRubPrice();
  setRubBusy(rubBusy);
  rubPay.textContent = open ? "Продолжить тестовую оплату" : "Перейти к тестовой оплате";
  rubRefresh.hidden = !order;
  rubStatus.textContent = order ? rubOrderLabels[order.status] : "";
  if (order?.status === "succeeded" && order.refunded_kopecks) {
    rubStatus.textContent += ` Частичный возврат — ${rubCurrency.format(order.refunded_kopecks / 100)}.`;
  }
}

async function loadRubCheckout() {
  const response = await api("/v1/payments/rub");
  if (!response.ok) return;
  rubQuote = await response.json();
  showRubOrder(rubQuote.latest_order);
  rubPanel.hidden = false;
  const returnOrder = new URLSearchParams(location.search).get("rub_order");
  if (returnOrder && /^[a-f0-9]{32}$/.test(returnOrder)) {
    rubOrderId = returnOrder;
    rubRefresh.hidden = false;
    if (await refreshRubOrder()) {
      const cleanUrl = new URL(location.href);
      cleanUrl.searchParams.delete("rub_order");
      history.replaceState(null, "", cleanUrl);
    }
  }
}

async function refreshRubOrder() {
  if (!rubOrderId) return false;
  setRubBusy(true);
  try {
    const response = await api(`/v1/payments/rub/${rubOrderId}/refresh`, {});
    if (response.status === 404) {
      showRubOrder(rubQuote.latest_order);
      rubStatus.textContent = "Заказ недоступен для этого аккаунта.";
      return true;
    }
    if (!response.ok) throw new Error();
    const {order} = await response.json();
    showRubOrder(order);
    await refreshAccountAccess();
    return true;
  } catch {
    rubStatus.textContent = "Проверка оплаты сейчас недоступна. Попробуйте ещё раз.";
    return false;
  } finally {
    setRubBusy(false);
  }
}

rubOffer.addEventListener("change", showRubPrice);
rubRefresh.addEventListener("click", refreshRubOrder);
rubPay.addEventListener("click", async () => {
  setRubBusy(true);
  try {
    const selection = rubOrderIsOpen() ? {order_id: rubCurrentOrder.id} : {offer_id: rubOffer.value};
    const response = await api("/v1/payments/rub/checkout", selection);
    if (response.status === 409) {
      const {detail} = await response.json();
      if (detail.code === "pending_order") {
        showRubOrder(detail.order);
        rubStatus.textContent = "Уже есть незавершённый заказ. Его срок и цена показаны выше. Продолжите оплату или проверьте её статус.";
        return;
      }
    }
    if (!response.ok) throw new Error();
    const checkout = await response.json();
    showRubOrder(checkout.order);
    if (checkout.confirmation_url) {
      location.assign(checkout.confirmation_url);
      return;
    }
    await refreshRubOrder();
  } catch {
    rubStatus.textContent = "Не удалось открыть тестовую оплату. Повторите попытку.";
  } finally {
    setRubBusy(false);
  }
});

let loginGeneration = 0;
let loginChallenge = null;
let loginByRedirect = false;

async function loadTelegramLogin() {
  if (typeof window.Telegram?.Login?.auth === "function") return true;
  if (!telegramScript) {
    telegramScript = new Promise(resolve => {
      const script = document.createElement("script");
      script.src = "https://oauth.telegram.org/js/telegram-login.js?6";
      let completed = false;
      const finish = ok => {
        if (completed) return;
        completed = true;
        clearTimeout(timeout);
        if (!ok) script.remove();
        resolve(ok);
      };
      const timeout = setTimeout(() => finish(false), 12000);
      script.onload = () => finish(typeof window.Telegram?.Login?.auth === "function");
      script.onerror = () => finish(false);
      document.head.append(script);
    });
  }
  const loaded = await telegramScript;
  if (!loaded) telegramScript = null;
  return loaded;
}

async function prepareLogin(message = "Войдите для доступа к аккаунту AriGram.") {
  const generation = ++loginGeneration;
  loginChallenge = null;
  loginByRedirect = false;
  login.hidden = false;
  login.disabled = true;
  login.textContent = "Войти через Telegram";
  statusText.textContent = "Подготовка входа…";
  try {
    const requestedAt = Date.now();
    const response = await api("/v1/login/challenge", {});
    if (!response.ok) {
      statusText.textContent = "Не удалось подготовить вход. Код HTTP: " + response.status + ".";
      return;
    }
    const challenge = await response.json();
    if (generation !== loginGeneration) return;
    if (challenge.mode === "redirect") {
      loginByRedirect = true;
      statusText.textContent = message;
      return;
    }
    if (!await loadTelegramLogin()) {
      statusText.textContent = "Не удалось загрузить Telegram Login. Проверьте соединение и повторите.";
      return;
    }
    if (!Number.isSafeInteger(Number(challenge.client_id)) || Number(challenge.client_id) <= 0 ||
        typeof challenge.nonce !== "string" || !challenge.nonce ||
        !Number.isFinite(challenge.expires_in) || challenge.expires_in <= 15) {
      statusText.textContent = "Неверная конфигурация Telegram Login. Обратитесь в поддержку.";
      return;
    }
    if (generation !== loginGeneration) return;
    loginChallenge = {...challenge, refreshAfter: requestedAt + (challenge.expires_in - 15) * 1000};
    statusText.textContent = message;
  } catch {
    statusText.textContent = "Не удалось связаться с AriGram. Проверьте соединение и повторите.";
  } finally {
    if (generation === loginGeneration) login.disabled = false;
  }
}

async function startTelegramRedirect() {
  login.disabled = true;
  try {
    const response = await api("/v1/login/oidc/start", {});
    if (!response.ok) throw new Error();
    const {authorization_url: authorizationUrl} = await response.json();
    const url = new URL(authorizationUrl);
    if (url.origin !== "https://oauth.telegram.org" || url.pathname !== "/auth") throw new Error();
    location.assign(url);
  } catch {
    statusText.textContent = "Не удалось начать вход через Telegram. Повторите попытку.";
    login.disabled = false;
  }
}

login.onclick = () => {
  if (loginByRedirect) {
    void startTelegramRedirect();
    return;
  }
  const challenge = loginChallenge;
  if (!challenge || Date.now() >= challenge.refreshAfter) {
    void prepareLogin("Запрос на вход обновлён. Нажмите «Войти через Telegram» ещё раз.");
    return;
  }
  loginChallenge = null;
  const generation = ++loginGeneration;
  login.textContent = "Начать вход заново";
  statusText.textContent = "Подтвердите вход в Telegram и вернитесь в этот браузер.";
  try {
    window.Telegram.Login.auth(
      {client_id: Number(challenge.client_id), scope: ["profile"], nonce: challenge.nonce, lang: "ru"},
      async data => {
        if (generation !== loginGeneration) return;
        ++loginGeneration;
        login.disabled = true;
        if (!data?.id_token) {
          await prepareLogin("Telegram не завершил вход. Разрешите всплывающее окно и повторите.");
          return;
        }
        try {
          const verified = await api("/v1/login/telegram", {id_token: data.id_token});
          if (verified.ok) {
            location.reload();
            return;
          }
          const reason = verified.headers.get("X-AriGram-Login-Result");
          const message = reason === "challenge-cookie"
            ? "Браузер не передал данные проверки. Откройте кабинет в обычном браузере с разрешёнными cookies и повторите."
            : reason?.startsWith("challenge-")
              ? "Запрос на вход обновлён. Нажмите «Войти через Telegram» ещё раз."
              : reason === "provider-keys" || verified.status === 503
                ? "Не удалось связаться с Telegram. Повторите позже."
                : "Telegram вернул ответ, который сервер не смог подтвердить. Код LOGIN_VERIFY_" + verified.status + ".";
          await prepareLogin(message);
        } catch {
          await prepareLogin("Связь с AriGram прервалась. Повторите вход.");
        }
      },
    );
  } catch {
    if (generation === loginGeneration) {
      void prepareLogin("Не удалось открыть Telegram Login. Разрешите всплывающие окна и повторите.");
    }
  }
};

logout.addEventListener("click", async () => {
  if (logout.disabled) return;
  logout.disabled = true;
  try {
    const response = await api("/v1/logout", {});
    if (!response.ok && response.status !== 401) throw new Error();
    location.reload();
  } catch {
    statusText.textContent = "Не удалось завершить сеанс. Проверьте соединение и повторите.";
    logout.disabled = false;
  }
});

mfa.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = mfa.querySelector("button");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const result = await api("/v1/control/elevate", {code: mfa.elements.code.value});
    if (result.status === 403 || result.status === 422) {
      statusText.textContent = "Код не принят.";
      return;
    }
    if (!result.ok) throw new Error();
    const stats = await api("/v1/control/summary");
    if (!stats.ok) throw new Error();
    const data = await stats.json();
    const fields = {
      "Подтверждённые аккаунты": data.verified_accounts,
      "Тестовые платежи": data.telegram_test_ledger.payments,
      "Тестовые возвраты": data.telegram_test_ledger.refunds,
      "Тестовые XTR после возвратов": data.telegram_test_ledger.unrefunded_xtr,
      "Успешные тестовые оплаты ЮKassa": data.rub_test_ledger.payments,
      "Тестовые рубли после возвратов": rubCurrency.format(data.rub_test_ledger.unrefunded_kopecks / 100),
      "Открытые обращения": data.open_tickets,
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
  } catch {
    statusText.textContent = "Не удалось открыть AriGram Control. Проверьте соединение и повторите.";
  } finally {
    mfa.reset();
    button.disabled = false;
  }
});

redeem.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = redeem.querySelector("button");
  if (button.disabled) return;
  button.disabled = true;
  try {
    const response = await api("/v1/promos/redeem", {code: redeem.elements.promo.value.trim()});
    if (!response.ok) {
      statusText.textContent = "Промокод недоступен.";
      return;
    }
    redeem.reset();
    await refreshAccountAccess();
  } catch {
    statusText.textContent = "Не удалось подтвердить промокод. Проверь соединение и повтори.";
  } finally {
    button.disabled = false;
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
    const managed = await api("/v1/control/vpn/managed");
    if (managed.ok) {
      const {nodes} = await managed.json();
      const labels = {awaiting_lease:"Ожидаем подключения агента", expired:"Срок синхронизации истёк",
        awaiting_ack:"Ожидаем подтверждения", negative_ack:"Узел сообщил об ошибке",
        stale_ack:"Подтверждение устарело", revision_changed:"Ожидаем применения изменений",
        confirmed:"Узел подтвердил конфигурацию"};
      if (nodes.length) vpnStatus.textContent = "";
      for (const node of nodes) {
        const item = document.createElement("li");
        item.textContent = [node.id, node.country, node.tier, labels[node.phase] || "Нет данных"].join(" · ");
        vpnNodes.append(item);
      }
    }
    for (const server of servers) {
      const item = document.createElement("li");
      const label = document.createElement("strong");
      const pool = vpnPoolNames[server.pool] ?? server.pool;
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
  const url = new URL(location.href);
  const result = url.searchParams.get("login");
  if (result !== null) {
    url.searchParams.delete("login");
    history.replaceState(null, "", url);
  }
  const response = await api("/v1/subscription");
  if (response.ok) showAccount(await response.json());
  else if (response.status === 401) {
    const messages = new Map([
      ["challenge", "Запрос на вход истёк или открыт в другом браузере. Начните вход снова."],
      ["cancelled", "Вход через Telegram отменён."],
      ["provider", "Telegram не завершил вход. Повторите попытку."],
      ["verify", "Сервер не смог подтвердить ответ Telegram. Повторите вход или обратитесь в поддержку."],
    ]);
    await prepareLogin(messages.get(result));
  } else throw new Error();
})().catch(() => { statusText.textContent = "Сервис сейчас недоступен."; });

const linkForm = document.querySelector("#messenger-link");
const linkStatus = document.querySelector("#link-status");
linkForm.addEventListener("submit", async event => {
  event.preventDefault();
  const code = linkForm.elements.code.value.trim().toUpperCase();
  if (!/^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(code)) {
    linkStatus.textContent = "Нужен код из приложения AriGram.";
    return;
  }
  const platform = linkForm.elements.platform.value;
  const consent = linkForm.elements.consent.checked;
  linkForm.reset();
  try {
    const response = await api("/v1/native/links/confirm", {platform, code, consent});
    linkStatus.textContent = response.status === 204 ? "Подтверждено. Обновите статус в приложении."
      : response.status === 401 ? "Войдите в кабинет." : "Проверьте код, аккаунт, платформу и срок действия.";
  } catch { linkStatus.textContent = "Не удалось проверить результат. Проверьте статус в приложении."; }
});
document.querySelector("#unlink-apps").addEventListener("click", async () => {
  if (!window.confirm("Завершить доступ всех привязанных приложений AriGram к статусу аккаунта?")) return;
  try {
    const response = await fetch("/v1/native/links", {method:"DELETE"});
    linkStatus.textContent = response.status === 204 ? "Доступ приложений отозван." : "Не удалось отозвать доступ.";
  } catch { linkStatus.textContent = "Сеть недоступна. Повторите отзыв."; }
});
logout.addEventListener("click", () => { linkForm.reset(); linkStatus.textContent = ""; });
