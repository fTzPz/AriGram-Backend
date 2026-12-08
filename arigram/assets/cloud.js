(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const form = el("cloud-form");
  const status = el("cloud-status");
  const defaults = {theme: "dark", accent: "violet", text_size: "normal", compact: false,
    reduce_motion: false, favorite_node_ids: []};
  let state = null;
  let revision = 0;
  let nodes = [];
  let dirty = false;
  let busy = false;
  let generation = 0;

  function preferences() {
    return {theme: form.elements.theme.value, accent: form.elements.accent.value,
      text_size: form.elements.text_size.value, compact: form.elements.compact.checked,
      reduce_motion: form.elements.reduce_motion.checked,
      favorite_node_ids: Array.from(form.elements.favorites.selectedOptions, option => option.value).sort()};
  }

  function apply(value) {
    const root = document.documentElement;
    root.dataset.theme = value.theme;
    root.dataset.accent = value.accent;
    root.dataset.textSize = value.text_size;
    root.dataset.compact = String(value.compact);
    root.dataset.reduceMotion = String(value.reduce_motion);
  }

  function controls() {
    el("cloud-fields").disabled = busy || state === null;
    el("cloud-refresh").disabled = busy;
    el("cloud-pause").disabled = busy || !state?.enabled;
    el("cloud-delete").disabled = busy || !state?.preferences;
    el("cloud-use-server").disabled = busy;
    el("cloud-use-draft").disabled = busy || state === null;
  }

  function paint(value) {
    state = value;
    revision = value.revision;
    dirty = false;
    const prefs = value.preferences ?? defaults;
    for (const key of ["theme", "accent", "text_size"]) form.elements[key].value = prefs[key];
    for (const key of ["compact", "reduce_motion"]) form.elements[key].checked = prefs[key];
    form.elements.consent.checked = value.enabled;
    const favorites = new Set(prefs.favorite_node_ids);
    form.elements.favorites.replaceChildren(...[...new Set([...nodes, ...favorites])].sort().map(id => {
      const option = document.createElement("option");
      option.value = id;
      option.textContent = nodes.includes(id) ? id : id + " (удалён из каталога)";
      option.selected = favorites.has(id);
      return option;
    }));
    el("cloud-nodes-help").textContent = nodes.length
      ? "Можно выбрать несколько узлов. Избранное не меняет права доступа и не подтверждает подключение."
      : "В каталоге пока нет собственных узлов. Избранное появится после их регистрации.";
    el("cloud-conflict").hidden = true;
    if (value.enabled) apply(prefs);
    controls();
  }

  function describe() {
    status.textContent = state.enabled
      ? "Синхронизация включена. Версия " + state.revision + "."
      : state.preferences
        ? "Синхронизация приостановлена. Копия настроек сохранена в Cloud."
        : "Синхронизация выключена. Настройки в Cloud отсутствуют.";
  }

  async function load() {
    if (busy) return;
    const request = ++generation;
    try {
      const value = await toolRequest("/v1/cloud/settings");
      if (request !== generation || busy) return;
      nodes = value.available_node_ids;
      state = value;
      if (dirty) {
        if (revision !== value.revision) {
          if (!value.enabled) form.elements.consent.checked = false;
          el("cloud-conflict").hidden = false;
          status.textContent = "Настройки изменились на другом устройстве. Ваш черновик сохранён в форме.";
        }
        controls();
        return;
      }
      paint(value);
      describe();
    } catch (error) {
      if (request !== generation) return;
      status.textContent = error.status === 401
        ? "Войдите в аккаунт, чтобы получить настройки Cloud."
        : "Не удалось получить настройки. Черновик остаётся в форме.";
      if (error.status === 401) { state = null; controls(); }
    }
  }

  async function mutate(action) {
    if (busy || state === null) return;
    busy = true;
    ++generation;
    controls();
    try {
      const result = await action();
      paint(result);
      describe();
      return true;
    } catch (error) {
      status.textContent = error.status === 409
        ? "Настройки изменились на другом устройстве. Получите изменения Cloud: черновик останется в форме."
        : error.status === 422
          ? "Проверьте согласие и избранные узлы. Удалённые из каталога узлы нужно снять с выбора."
          : "Изменение не подтверждено. Черновик остаётся в форме; можно повторить попытку.";
      // Even if only a retry is needed, refreshing must not overwrite this draft.
      dirty = true;
    } finally {
      busy = false;
      controls();
    }
    return false;
  }

  async function save() {
    if (!form.reportValidity()) return;
    const input = {revision, consent: form.elements.consent.checked, preferences: preferences()};
    await mutate(() => toolRequest("/v1/cloud/settings", "PUT", input));
  }

  form.addEventListener("change", () => { dirty = true; apply(preferences()); });
  form.addEventListener("submit", event => { event.preventDefault(); void save(); });
  el("cloud-refresh").addEventListener("click", () => { void load(); });
  el("cloud-use-server").addEventListener("click", () => {
    if (!state || !window.confirm("Заменить ваш черновик настройками из Cloud?")) return;
    paint(state);
    apply(state.preferences ?? defaults);
    describe();
  });
  el("cloud-use-draft").addEventListener("click", async () => {
    if (!state || !form.reportValidity()) return;
    if (!window.confirm("Заменить сохранённую версию Cloud вашим вариантом из формы?")) return;
    revision = state.revision;
    await save();
  });
  el("cloud-pause").addEventListener("click", async () => {
    if (dirty && !window.confirm("Приостановить синхронизацию и закрыть несохранённый черновик?")) return;
    await mutate(() => toolRequest("/v1/cloud/settings/pause", "POST", {revision}));
  });
  el("cloud-delete").addEventListener("click", async () => {
    if (!window.confirm("Удалить настройки из Cloud и выключить синхронизацию? Сохранённые в приложениях настройки и подписка не изменятся.")) return;
    if (await mutate(() => toolRequest(`/v1/cloud/settings?revision=${revision}`, "DELETE"))) apply(defaults);
  });
  window.addEventListener("focus", () => { if (!el("cloud-panel").hidden) void load(); });
  window.AriCloud = {show() { el("cloud-panel").hidden = false; void load(); }};
})();
