const tool = id => document.getElementById(id);
const toolConfiguration = fetch("/v1/tools").then(response => {
  if (!response.ok) throw new Error();
  return response.json();
});

function folded(text) {
  return text.normalize("NFC").toLocaleLowerCase("ru");
}

function matchingNotes(notes, query) {
  const tokens = folded(query).trim().split(/\s+/).filter(Boolean);
  return notes.filter(note => {
    const text = folded(note.title + "\n" + note.body);
    return tokens.every(token => text.includes(token));
  });
}

function inspectLink(input) {
  const text = input.trim();
  if (!/^https?:\/\//i.test(text) || /[\s\u0000-\u0020\u007f\\]/u.test(text)) return null;
  let url;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  const flags = [];
  if (url.protocol === "http:") flags.push("Соединение без HTTPS.");
  if (text.split(/[/?#]/u)[2]?.includes("@")) flags.push("В адресе есть данные перед знаком @.");
  if (url.hostname.startsWith("[") || /^\d+(?:\.\d+){3}$/.test(url.hostname)) flags.push("Адрес ведёт на IP.");
  if (url.hostname.split(".").some(label => label.startsWith("xn--"))) flags.push("Международное имя домена. Сверьте его с ожидаемым адресом.");
  const comparisonHost = url.hostname.replace(/\.$/u, "");
  if (!comparisonHost.includes(".") && !comparisonHost.startsWith("[")) flags.push("Имя хоста без доменной зоны.");
  return {host: url.hostname, flags};
}

function checkModeration(text, rules, checkInvites) {
  const normalized = folded(text);
  const phrases = [...new Set(rules.split(/\r?\n/).map(rule => folded(rule.trim())).filter(Boolean))];
  const matches = phrases.filter(phrase => normalized.includes(phrase));
  const invite = checkInvites && /(?:^|[\s\p{Z}(\[\{"'«“‘<])(?:(?:https?:\/\/)?(?:t\.me|telegram\.me)\/(?:joinchat\/|\+)|tg:\/\/join\?invite=)[\w-]+/iu.test(text);
  return {matches, invite};
}

async function toolRequest(path, method = "GET", data) {
  const options = {method};
  if (data !== undefined) {
    options.headers = {"Content-Type": "application/json"};
    options.body = JSON.stringify(data);
  }
  const response = await fetch(path, options);
  if (!response.ok) {
    const error = new Error("AriGram request failed");
    error.status = response.status;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}

tool("guard-form").addEventListener("submit", event => {
  event.preventDefault();
  const result = inspectLink(event.currentTarget.elements.url.value);
  tool("guard-result").textContent = result
    ? [result.host, ...result.flags, "Проверка структуры адреса. Репутация сайта неизвестна."].join("\n")
    : "Введите полный HTTP- или HTTPS-адрес.";
});

tool("moderation-form").addEventListener("submit", event => {
  event.preventDefault();
  const fields = event.currentTarget.elements;
  if (!fields.rules.value.trim() && !fields.invites.checked) {
    tool("moderation-result").textContent = "Введите правило или включите проверку приглашений.";
    return;
  }
  const {matches, invite} = checkModeration(fields.text.value, fields.rules.value, fields.invites.checked);
  const findings = matches.map(match => "Совпадение с правилом: " + match);
  if (invite) findings.push("Найдена пригласительная ссылка Telegram.");
  tool("moderation-result").textContent = findings.join("\n") || "По этим правилам совпадений нет.";
});

const noteForm = tool("note-form");
const noteStatus = tool("notes-status");
let personalNotes = [];
let editingNote = null;
let draftId = null;
let noteBusy = false;
let notesRequest = 0;

function noteDraftChanged() {
  const original = editingNote ?? {title: "", body: ""};
  return noteForm.elements.title.value !== original.title || noteForm.elements.body.value !== original.body;
}

function editNote(note) {
  editingNote = note;
  draftId = null;
  noteForm.elements.title.value = note?.title ?? "";
  noteForm.elements.body.value = note?.body ?? "";
  tool("clear-note").hidden = !note;
  tool("delete-note").hidden = !note;
}

function renderNotes() {
  const matches = matchingNotes(personalNotes, tool("notes-query").value);
  const items = matches.map(note => {
    const item = document.createElement("li");
    const open = document.createElement("button");
    open.type = "button";
    open.textContent = note.title;
    open.onclick = () => {
      if (noteBusy) return;
      if (noteDraftChanged() && !window.confirm("Закрыть текущий черновик без сохранения?")) return;
      editNote(note);
      noteStatus.textContent = "";
      noteForm.elements.title.focus();
    };
    const body = document.createElement("p");
    body.textContent = note.body.length > 240 ? note.body.slice(0, 240) + "…" : note.body;
    item.append(open, body);
    return item;
  });
  tool("notes-list").replaceChildren(...items);
  if (!items.length) {
    const empty = document.createElement("li");
    empty.textContent = personalNotes.length ? "Заметок по этому запросу нет." : "У вас пока нет сохранённых заметок.";
    tool("notes-list").append(empty);
  }
}

async function refreshNotes() {
  const request = ++notesRequest;
  try {
    const {notes} = await toolRequest("/v1/notes");
    if (request !== notesRequest) return;
    personalNotes = notes;
    renderNotes();
  } catch {
    if (request === notesRequest) {
      noteStatus.textContent = "Не удалось получить заметки. Проверьте подключение и вход в аккаунт.";
    }
  }
}

function setNoteBusy(busy) {
  noteBusy = busy;
  for (const element of noteForm.elements) element.disabled = busy;
}

noteForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (noteBusy) return;
  draftId ??= editingNote?.id ?? crypto.randomUUID().replaceAll("-", "");
  const input = {
    title: noteForm.elements.title.value.trim(),
    body: noteForm.elements.body.value,
    revision: editingNote?.revision ?? 0,
  };
  if (!input.title) {
    noteStatus.textContent = "Введите заголовок.";
    return;
  }
  setNoteBusy(true);
  try {
    editNote(await toolRequest(`/v1/notes/${draftId}`, "PUT", input));
    noteStatus.textContent = "Заметка сохранена.";
    await refreshNotes();
  } catch (error) {
    noteStatus.textContent = error.status === 409 || error.status === 404
      ? "Заметка изменилась на другом устройстве. Получите изменения. Ваш черновик остаётся в форме."
      : error.status === 422
        ? "Проверьте длину полей. В аккаунте можно хранить до 100 заметок."
        : "Сохранение не подтверждено. Можно повторить попытку.";
  } finally {
    setNoteBusy(false);
  }
});

tool("notes-query").addEventListener("input", renderNotes);
tool("refresh-notes").addEventListener("click", refreshNotes);
tool("clear-note").addEventListener("click", () => {
  if (noteDraftChanged() && !window.confirm("Закрыть текущий черновик без сохранения?")) return;
  editNote(null);
  noteStatus.textContent = "";
});
tool("delete-note").addEventListener("click", async () => {
  if (!editingNote || !window.confirm("Удалить заметку из вашего аккаунта AriGram?")) return;
  const {id, revision} = editingNote;
  setNoteBusy(true);
  try {
    await toolRequest(`/v1/notes/${id}?revision=${revision}`, "DELETE");
    editNote(null);
    noteStatus.textContent = "Заметка удалена.";
    await refreshNotes();
  } catch (error) {
    noteStatus.textContent = error.status === 409
      ? "Заметка изменилась на другом устройстве. Получите актуальную версию."
      : "Удаление не подтверждено. Можно повторить попытку.";
  } finally {
    setNoteBusy(false);
  }
});

async function refreshSessionOverview() {
  const output = tool("session-overview");
  try {
    const data = await toolRequest("/v1/privacy/sessions");
    output.textContent = "Другие активные сеансы AriGram: " + data.other_sessions;
  } catch {
    output.textContent = "Не удалось получить состояние сеансов.";
  }
}

tool("refresh-sessions").addEventListener("click", refreshSessionOverview);
tool("revoke-sessions").addEventListener("click", async event => {
  if (!window.confirm("Завершить остальные сеансы AriGram? Этот сеанс и сеансы Telegram не изменятся.")) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const {revoked} = await toolRequest("/v1/privacy/sessions/others", "DELETE");
    tool("privacy-status").textContent = "Завершено сеансов AriGram: " + revoked;
    await refreshSessionOverview();
  } catch {
    tool("privacy-status").textContent = "Не удалось завершить другие сеансы.";
  } finally {
    button.disabled = false;
  }
});

const guardSignalNames = {
  CREDENTIAL_REQUEST: "Запрос пароля, токена аккаунта, секретной фразы, кода входа, резервного кода или кода безопасности карты.",
  GIVEAWAY_CLAIM: "Розыгрыш с предложением забрать приз.",
  PAYMENT_REQUEST: "Предложение внести предоплату или комиссию.",
  URGENCY: "Попытка поторопить получателя.",
  EXECUTABLE_REQUEST: "Предложение скачать или запустить исполняемый файл.",
  REMOTE_ACCESS_REQUEST: "Предложение установить программу удалённого управления или передать доступ к устройству.",
  QR_LOGIN: "Предложение авторизоваться через QR-код.",
};
tool("guard-message-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const output = tool("guard-message-result");
  if (!form.elements.consent.checked) return;
  const button = form.querySelector("button");
  button.disabled = true;
  output.textContent = "Проверка…";
  try {
    const result = await toolRequest("/v1/guard/message", "POST", {text: form.elements.text.value});
    const label = {HIGH: "Обнаружены серьёзные признаки риска.", CAUTION: "Обнаружены признаки, требующие внимания.", NO_SIGNAL: "Известных признаков не обнаружено."}[result.level];
    output.textContent = [label, ...result.signals.map(signal => guardSignalNames[signal] || "Дополнительный признак риска."), "Эвристика не подтверждает безопасность сообщения или личность отправителя."].join("\n");
  } catch {
    output.textContent = "Не удалось проверить сообщение. Проверьте вход и длину текста.";
  } finally {
    form.elements.consent.checked = false;
    button.disabled = false;
  }
});

tool("ai-form").addEventListener("submit", async event => {
  event.preventDefault();
  const fields = event.currentTarget.elements;
  const button = event.currentTarget.querySelector("button");
  const status = tool("ai-status");
  tool("ai-result").textContent = "";
  button.disabled = true;
  status.textContent = "AriAI обрабатывает запрос…";
  try {
    const {text} = await toolRequest("/v1/ai/assist", "POST", {
      task: fields.task.value,
      text: fields.text.value,
      own_text: fields.own_text.checked,
    });
    fields.own_text.checked = false;
    tool("ai-result").textContent = text;
    status.textContent = "";
  } catch (error) {
    status.textContent = error.status === 429 ? "Дневной лимит AriAI исчерпан."
      : error.status === 422 ? "Введите текст и подтвердите отправку."
      : "AriAI сейчас недоступен.";
  } finally {
    button.disabled = false;
  }
});

function showReleases(releases) {
  const statuses = tool("releases-status");
  statuses.textContent = releases.length ? "" : "Пока нет опубликованных сборок.";
  const items = releases.map(release => {
    const item = document.createElement("li");
    const link = document.createElement("a");
    const platform = release.platform === "android" ? "Android" : "Windows";
    link.href = release.url;
    link.rel = "noreferrer";
    link.textContent = `${platform} · ${release.version}`;
    const checksum = document.createElement("p");
    checksum.textContent = "SHA-256 " + release.sha256;
    item.append(link, checksum);
    return item;
  });
  tool("release-list").replaceChildren(...items);
}

async function showStarsHistory() {
  try {
    const {payments} = await toolRequest("/v1/payments");
    const items = payments.map(payment => {
      const row = document.createElement("li");
      const date = new Date(payment.occurred_at * 1000).toLocaleDateString("ru-RU");
      row.textContent = `${date} · ${payment.price_xtr} Stars · ${payment.refunded_at === null ? "Оплачено" : "Возврат"}`;
      return row;
    });
    tool("stars-list").replaceChildren(...items);
    tool("stars-status").textContent = items.length ? "" : "Пока нет тестовых покупок Stars.";
  } catch {
    tool("stars-status").textContent = "Не удалось загрузить историю покупок.";
  }
}

function showAccountTools() {
  for (const id of ["notes-panel", "privacy-panel", "pay-panel"]) tool(id).hidden = false;
  showVpnAccount();
  window.AriCloud.show();
  document.querySelectorAll("[data-account-link]").forEach(link => { link.hidden = false; });
  tool("guard-message-form").hidden = false;
  void refreshSessionOverview();
  refreshNotes();
  showStarsHistory();
  toolConfiguration.then(config => {
    tool("ai-panel").hidden = !config.ai_available;
    tool("ai-nav").hidden = !config.ai_available;
    if (config.test_stars_url) {
      const link = tool("stars-bot");
      link.href = config.test_stars_url;
      link.hidden = false;
    }
  }).catch(() => {});
}

toolConfiguration.then(config => showReleases(config.releases)).catch(() => {
  tool("releases-status").textContent = "Список обновлений сейчас недоступен.";
});
