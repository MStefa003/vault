// The extension's background worker: the only part that talks to VaultRust.
//
// The browser starts VaultRust.exe as a "native messaging host" and keeps
// it running while this worker is connected; it passes each message on to
// the running VaultRust app, which answers only if this browser was
// approved there (the token below) and the vault is unlocked. The pages and
// the script in each web page talk to this worker, never to VaultRust.
//
// Nothing from the vault is stored here. A password the user just signed in
// with is kept in memory (session storage) until they choose to save it or
// not, for at most a few minutes.

const HOST = "com.vaultrust.browser";
const ANSWER_TIMEOUT = 8000;
const PENDING_FOR = 3 * 60 * 1000;

// --- Talking to VaultRust ---------------------------------------------------

/// The connection to the helper; answers come back in order.
let link = null;

function connect() {
  const port = chrome.runtime.connectNative(HOST);
  const conn = { port, queue: [], closed: false };
  port.onMessage.addListener((msg) => conn.queue.shift()?.(msg));
  port.onDisconnect.addListener(() => {
    // Firefox reports why on the port, Chromium in lastError.
    const why = port.error?.message ?? chrome.runtime.lastError?.message ?? "";
    // The helper isn't registered for this browser (or was removed).
    const error = /not found|forbidden|access|no such native/i.test(why) ? "no_host" : "no_reply";
    conn.closed = true;
    for (const answer of conn.queue.splice(0)) answer({ error });
    if (link === conn) link = null;
  });
  return conn;
}

async function token() {
  const { token } = await chrome.storage.local.get("token");
  if (token) return token;
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const fresh = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  await chrome.storage.local.set({ token: fresh });
  return fresh;
}

/// Send one request to VaultRust. Always resolves: failures come back as
/// `{ error: "..." }`.
async function ask(message) {
  const tok = await token();
  if (!link || link.closed) link = connect();
  const conn = link;
  return new Promise((resolve) => {
    let done = false;
    const answer = (reply) => {
      if (done) return;
      done = true;
      resolve(reply ?? { error: "no_reply" });
    };
    conn.queue.push(answer);
    try {
      conn.port.postMessage({ v: 1, token: tok, ...message });
    } catch {
      conn.closed = true;
      answer({ error: "no_reply" });
    }
    setTimeout(() => {
      if (done) return;
      // Out of step now: start again with a fresh connection.
      answer({ error: "no_reply" });
      conn.closed = true;
      try {
        conn.port.disconnect();
      } catch {}
      if (link === conn) link = null;
    }, ANSWER_TIMEOUT);
  });
}

// --- Helpers ----------------------------------------------------------------

const isWeb = (url) => /^https?:/i.test(url ?? "");
const hostOf = (url) => {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return "";
  }
};

/// Ask the script in a frame to do something; inject it first into pages
/// that were open before the extension was installed.
async function toFrame(tabId, frameId, message) {
  try {
    return await chrome.tabs.sendMessage(tabId, message, { frameId });
  } catch {
    try {
      await chrome.scripting.executeScript({ target: { tabId, frameIds: [frameId] }, files: ["content.js"] });
      return await chrome.tabs.sendMessage(tabId, message, { frameId });
    } catch {
      return null;
    }
  }
}

/// Fill login `id` into a frame of a tab. VaultRust checks again that the
/// login belongs to the frame's site. Returns null or an error code.
async function fill(tabId, frameId, url, id) {
  const reply = await ask({ type: "fill", url, id });
  if (reply.error) return reply.error;
  const done = await toFrame(tabId, frameId, {
    type: "fill",
    host: reply.host,
    username: reply.username ?? "",
    password: reply.password ?? "",
    code: reply.code ?? "",
  });
  updateBadge(tabId);
  return done?.filled ? null : "no_form";
}

/// Fill card or identity `id` into a frame of a tab (VaultRust only sends
/// card details to https pages). Returns null or an error code.
async function fillForm(tabId, frameId, url, id) {
  const reply = await ask({ type: "fillForm", url, id });
  if (reply.error) return reply.error;
  const done = await toFrame(tabId, frameId, { type: "fillForm", data: reply });
  return done?.filled ? null : "no_fields";
}

// --- Which frame of a tab to fill ---------------------------------------------

// Per tab, what the script in each frame said it can fill ("login", "card",
// "identity") and when a field in it last had the focus. Kept in session
// storage, as the worker may stop between a page loading and the popup
// opening; written one at a time so frames reporting together don't
// overwrite each other.
let frameWrites = Promise.resolve();

async function framesOf(tabId) {
  const key = `frames:${tabId}`;
  return (await chrome.storage.session.get(key))[key] ?? {};
}

function noteFrame(tabId, frameId, info) {
  frameWrites = frameWrites
    .then(async () => {
      const all = await framesOf(tabId);
      await chrome.storage.session.set({ [`frames:${tabId}`]: { ...all, [frameId]: { ...all[frameId], ...info } } });
    })
    .catch(() => {});
  return frameWrites;
}

function forgetFrames(tabId) {
  frameWrites = frameWrites.then(() => chrome.storage.session.remove(`frames:${tabId}`)).catch(() => {});
}

/// The frames of `tab` to try for filling `what` (a list of kinds), best
/// first: the one last used, then those with such a form (the top frame
/// first), then the top frame anyway.
async function framesFor(tab, what) {
  const all = await framesOf(tab.id);
  const list = Object.entries(all)
    .map(([id, f]) => ({ ...f, frameId: Number(id) }))
    .filter((f) => isWeb(f.url) && what.some((w) => f[w]));
  list.sort((a, b) => (b.focused ?? 0) - (a.focused ?? 0) || a.frameId - b.frameId);
  if (!list.some((f) => f.frameId === 0)) list.push({ frameId: 0, url: tab.url });
  return list;
}

// When filling fails in every frame, the most useful reason to give.
const FRAME_ERRORS = { not_found: 1, insecure: 2, no_form: 3, no_fields: 3 };

/// Fill item `id` into whichever frame of `tab` has the form, with
/// `fillFrame` (`fill` or `fillForm`). Returns null or an error code.
async function fillTab(tab, what, id, fillFrame) {
  let worst = null;
  for (const f of await framesFor(tab, what)) {
    const error = await fillFrame(tab.id, f.frameId, f.url, id);
    if (!error) return null;
    // Locked, not approved…: the same in every frame.
    if (!FRAME_ERRORS[error]) return error;
    if (!worst || FRAME_ERRORS[error] > FRAME_ERRORS[worst]) worst = error;
  }
  return worst;
}

const sameSite = (a, b) => a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);

/// Put a generated password into the password fields of the tab's frame
/// with a login form (frames of the same site only).
async function fillPasswordTab(tab, password) {
  const site = hostOf(tab.url);
  for (const f of await framesFor(tab, ["login"])) {
    if (f.frameId !== 0 && !sameSite(hostOf(f.url), site)) continue;
    const done = await toFrame(tab.id, f.frameId, { type: "fillPassword", password });
    if (done?.filled) return done;
  }
  return { filled: 0 };
}

// --- The toolbar badge: how many logins the current site has ---------------

const counts = new Map();
let lastState = "unknown";

async function updateBadge(tabId) {
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return;
  }
  let text = "";
  if (isWeb(tab.url)) {
    const reply = await ask({ type: "logins", url: tab.url });
    lastState = reply.error ?? "unlocked";
    const n = reply.logins?.length ?? 0;
    counts.set(tabId, n);
    text = n ? String(n) : "";
  } else {
    counts.set(tabId, 0);
  }
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
}

chrome.action.setBadgeBackgroundColor({ color: "#237f58" }).catch(() => {});
chrome.tabs.onActivated.addListener(({ tabId }) => updateBadge(tabId));
chrome.tabs.onUpdated.addListener((tabId, info) => {
  // A new page: its frames report again.
  if (info.status === "loading") forgetFrames(tabId);
  if (info.status === "complete") updateBadge(tabId);
});
chrome.tabs.onRemoved.addListener((tabId) => {
  counts.delete(tabId);
  menus.delete(tabId);
  forgetFrames(tabId);
  chrome.storage.session.remove(`pending:${tabId}`);
});

// Pages open before the extension was installed get its script too.
chrome.runtime.onInstalled.addListener(async () => {
  for (const tab of await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] })) {
    chrome.scripting
      .executeScript({ target: { tabId: tab.id, allFrames: true }, files: ["content.js"] })
      .catch(() => {});
  }
});

// --- The menu in login fields -----------------------------------------------

/// Per tab: the frame whose field the menu belongs to.
const menus = new Map();

async function menuData(tabId) {
  const m = menus.get(tabId);
  if (!m) return { error: "no_reply" };
  if (m.form) {
    const reply = await ask({ type: "forms", what: m.form });
    const insecure = m.form === "card" && !/^https:/i.test(m.url) && !/^http:\/\/(localhost|127\.0\.0\.1)[:/]/i.test(m.url);
    return { ...reply, host: hostOf(m.url), form: m.form, insecure };
  }
  const reply = await ask({ type: "logins", url: m.url });
  return { ...reply, host: hostOf(m.url), newPassword: m.newPassword };
}

/// How many cards or identities the vault has, kept for a minute so
/// focusing fields doesn't ask every time.
const formCounts = new Map();

async function formCount(what) {
  const known = formCounts.get(what);
  if (known && Date.now() - known.time < 60000) return known.n;
  const reply = await ask({ type: "forms", what });
  const n = reply.items?.length ?? 0;
  formCounts.set(what, { n, time: Date.now() });
  return n;
}

// --- Offering to save a login -------------------------------------------------

async function neverFor(host) {
  const { never = [] } = await chrome.storage.local.get("never");
  return never.includes(host);
}

async function pending(tabId) {
  const key = `pending:${tabId}`;
  const p = (await chrome.storage.session.get(key))[key];
  if (p && Date.now() - p.time < PENDING_FOR) return p;
  if (p) chrome.storage.session.remove(key);
  return null;
}

/// The user submitted a login form: offer to save the login if VaultRust
/// doesn't have it yet (or has another password for it).
async function captured(tab, frameUrl, username, password) {
  const host = hostOf(frameUrl);
  if (!password || !host || (await neverFor(host))) return;
  if (!username) {
    // The first page of a two-step login asked for it.
    const remembered = (await chrome.storage.session.get(`user:${tab.id}`))[`user:${tab.id}`];
    if (remembered?.host === host && Date.now() - remembered.time < PENDING_FOR) username = remembered.value;
  }
  const check = await ask({ type: "check", url: frameUrl, username, password });
  let state = check.state;
  if (check.error === "locked") state = "locked";
  if (state !== "new" && state !== "update" && state !== "locked") return;
  await chrome.storage.session.set({
    [`pending:${tab.id}`]: {
      url: frameUrl,
      host,
      username,
      password,
      state,
      id: check.id ?? "",
      title: check.title ?? "",
      time: Date.now(),
    },
  });
  // Pages that stay put (no new page loads) show the bar right away.
  setTimeout(() => toFrame(tab.id, 0, { type: "showBar" }), 600);
}

async function saveCaptured(tabId) {
  const p = await pending(tabId);
  if (!p) return { error: "not_found" };
  let { id } = p;
  if (p.state === "locked") {
    // Unlocked since: find out whether it's new after all.
    const check = await ask({ type: "check", url: p.url, username: p.username, password: p.password });
    if (check.error) return check;
    if (check.state === "same") {
      chrome.storage.session.remove(`pending:${tabId}`);
      return { ok: true };
    }
    id = check.id ?? "";
  }
  const reply = await ask({ type: "save", url: p.url, username: p.username, password: p.password, id });
  if (!reply.error) {
    chrome.storage.session.remove(`pending:${tabId}`);
    updateBadge(tabId);
  }
  return reply;
}

// --- Messages from the pages and the web page script --------------------------

const own = (sender) => sender.id === chrome.runtime.id && sender.url?.startsWith(chrome.runtime.getURL(""));
const ownPage = (sender, page) => own(sender) && new URL(sender.url).pathname === `/${page}`;

chrome.runtime.onMessage.addListener((msg, sender, respond) => {
  handle(msg, sender).then(respond, () => respond({ error: "no_reply" }));
  return true;
});

async function handle(msg, sender) {
  const tabId = sender.tab?.id;

  // The popup: any request, about the tab it was opened on.
  if (ownPage(sender, "popup.html")) {
    switch (msg.type) {
      case "ask":
        return ask(msg.request);
      case "fillTab": {
        const tab = await chrome.tabs.get(msg.tabId);
        return { error: await fillTab(tab, ["login"], msg.id, fill) };
      }
      case "fillFormTab": {
        const tab = await chrome.tabs.get(msg.tabId);
        const what = msg.kind === "card" || msg.kind === "identity" ? [msg.kind] : ["card", "identity"];
        return { error: await fillTab(tab, what, msg.id, fillForm) };
      }
      case "fillPassword":
        return fillPasswordTab(await chrome.tabs.get(msg.tabId), msg.password);
      case "refresh":
        updateBadge(msg.tabId);
        return {};
    }
    return { error: "bad_request" };
  }

  // The menu shown under a login field.
  if (ownPage(sender, "menu.html") && tabId !== undefined) {
    const m = menus.get(tabId);
    switch (msg.type) {
      case "menuData":
        return menuData(tabId);
      case "menuFill":
        if (!m) return { error: "no_reply" };
        toFrame(tabId, m.frameId, { type: "closeMenu" });
        return { error: await fill(tabId, m.frameId, m.url, msg.id) };
      case "menuFillForm": {
        if (!m) return { error: "no_reply" };
        const error = await fillForm(tabId, m.frameId, m.url, msg.id);
        if (!error) toFrame(tabId, m.frameId, { type: "closeMenu" });
        return { error };
      }
      case "menuGenerate": {
        if (!m) return { error: "no_reply" };
        const reply = await ask({ type: "generate", url: m.url });
        if (reply.error) return reply;
        await toFrame(tabId, m.frameId, { type: "fillPassword", password: reply.password });
        toFrame(tabId, m.frameId, { type: "closeMenu" });
        return {};
      }
      case "menuShow":
        return ask({ type: "show" });
      case "menuNew":
        if (m) toFrame(tabId, m.frameId, { type: "closeMenu" });
        formCounts.clear();
        return ask({ type: "new", url: m?.url ?? "", what: m?.form ?? "" });
      case "menuSize":
        if (m) toFrame(tabId, m.frameId, { type: "menuSize", height: msg.height });
        return {};
      case "menuClose":
        if (m) toFrame(tabId, m.frameId, { type: "closeMenu" });
        return {};
    }
    return { error: "bad_request" };
  }

  // The bar offering to save a login.
  if (ownPage(sender, "bar.html") && tabId !== undefined) {
    switch (msg.type) {
      case "barData": {
        const p = await pending(tabId);
        return p ? { state: p.state, host: p.host, username: p.username, title: p.title } : { error: "not_found" };
      }
      case "barSave": {
        const reply = await saveCaptured(tabId);
        if (reply.error === "locked") ask({ type: "show" });
        return reply;
      }
      case "barNever": {
        const p = await pending(tabId);
        if (p) {
          const { never = [] } = await chrome.storage.local.get("never");
          await chrome.storage.local.set({ never: [...new Set([...never, p.host])] });
        }
        chrome.storage.session.remove(`pending:${tabId}`);
        toFrame(tabId, 0, { type: "closeBar" });
        return {};
      }
      case "barClose":
        chrome.storage.session.remove(`pending:${tabId}`);
        toFrame(tabId, 0, { type: "closeBar" });
        return {};
      case "barSize":
        toFrame(tabId, 0, { type: "barSize", height: msg.height });
        return {};
    }
    return { error: "bad_request" };
  }

  // The script in web pages: only about its own frame, whose address comes
  // from the browser (sender.url), not from the page.
  if (sender.id === chrome.runtime.id && tabId !== undefined && isWeb(sender.url)) {
    switch (msg.type) {
      case "field": {
        // A login, card or address field got focus: show the icon (if
        // VaultRust is set up) and open the menu straight away when there
        // is something to fill in.
        noteFrame(tabId, sender.frameId, { url: sender.url, [msg.form ?? "login"]: true, focused: Date.now() });
        const icon = lastState === "unlocked" || lastState === "locked" || lastState === "unknown";
        if (msg.form === "card" || msg.form === "identity") {
          return { icon, open: lastState === "unlocked" && (await formCount(msg.form)) > 0 };
        }
        return {
          icon,
          open: lastState === "unlocked" && (counts.get(tabId) ?? 0) > 0 && hostOf(sender.url) !== "",
        };
      }
      case "openMenu":
        menus.set(tabId, {
          frameId: sender.frameId,
          url: sender.url,
          newPassword: !!msg.newPassword,
          form: msg.form === "card" || msg.form === "identity" ? msg.form : null,
        });
        return {};
      case "frame":
        noteFrame(tabId, sender.frameId, {
          url: sender.url,
          login: !!msg.login,
          card: !!msg.card,
          identity: !!msg.identity,
        });
        return {};
      case "captured":
        captured(sender.tab, sender.url, msg.username ?? "", msg.password ?? "");
        return {};
      case "username":
        if (msg.value) {
          chrome.storage.session.set({
            [`user:${tabId}`]: { host: hostOf(sender.url), value: msg.value, time: Date.now() },
          });
        }
        return {};
      case "ready":
        if (sender.frameId !== 0) return {};
        return { showBar: !!(await pending(tabId)) };
    }
  }
  return { error: "bad_request" };
}

// --- The fill shortcut ------------------------------------------------------------

// Alt+Shift+L: fill the most recently used login for the site; anything
// that needs a choice or an answer opens the popup instead.
chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !isWeb(tab.url)) return;
  const reply = await ask({ type: "logins", url: tab.url });
  const first = reply.logins?.[0];
  if (first && !(await fillTab(tab, ["login"], first.id, fill))) return;
  try {
    await chrome.action.openPopup();
  } catch {
    // Older browsers can't open the popup from here.
  }
});
