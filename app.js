import * as vault from "./lib/vault.js";
import { LockedError, AUTOLOCK_CHOICES } from "./lib/vault.js";
import { generate, periodInfo, formatCode } from "./lib/totp.js";
import { parseOtpauth, buildOtpauth, normalizeAccount, displayName, accountKey } from "./lib/otpauth.js";
import { isMigrationUri, parseMigration } from "./lib/migration.js";
import { encryptBackup, decryptBackup, isEncryptedBackup } from "./lib/backup.js";
import { readSyncStatus, readSyncBackup, clearSyncBackup } from "./lib/syncbackup.js";
import { loadBitmap, scanBitmap } from "./lib/qrscan.js";

const $ = (id) => document.getElementById(id);
const RING_CIRCUMFERENCE = 2 * Math.PI * 9;
const VIEW_MODE = new URLSearchParams(location.search).get("view") || "panel";
const TABBED = VIEW_MODE === "tab";
const PANEL = VIEW_MODE === "panel";

const state = {
  accounts: [],
  rows: new Map(),
  filter: "",
  bitmap: null,
  candidates: [],
  exportParts: new Map(),
  lastShot: null,
  shotUnchanged: false,
  selection: null,
  editingId: null,
  timer: null,
};

/* ------------------------------------------------------------------ views */

function showView(name) {
  for (const section of document.querySelectorAll(".view")) {
    section.hidden = section.id !== `view-${name}`;
  }
  // The capture band and the search box live outside <main>, so they are
  // toggled per view rather than by being inside one.
  $("capture-actions").hidden = name !== "add" || TABBED;
  updateSearchVisibility();
  if (name === "list") startTicking();
  else stopTicking();
}

// Only worth showing once the list is long enough to need it.
function updateSearchVisibility() {
  const onList = !$("view-list").hidden;
  $("search-row").hidden = !onList || state.accounts.length < 6;
}

let toastTimer = null;
function toast(message) {
  const el = $("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 1800);
}

function setStatus(el, message, kind = "") {
  el.textContent = message;
  el.className = `status ${kind}`.trim();
  el.hidden = !message;
}

function handleError(error) {
  if (error instanceof LockedError) {
    showView("unlock");
    return;
  }
  console.error(error);
  toast(error.message || String(error));
}

/* ----------------------------------------------------------- account list */

function matchesFilter(account) {
  if (!state.filter) return true;
  return `${account.issuer} ${account.name}`.toLowerCase().includes(state.filter);
}

function makeRow(account) {
  const li = document.createElement("li");
  li.className = "account";
  li.dataset.id = account.id;

  const main = document.createElement("div");
  main.className = "account-main";
  const issuer = document.createElement("div");
  issuer.className = "account-issuer";
  issuer.textContent = account.issuer || account.name || "Unnamed account";
  const name = document.createElement("div");
  name.className = "account-name";
  name.textContent = account.issuer ? account.name : account.type === "hotp" ? "counter based" : "";
  main.append(issuer, name);

  const code = document.createElement("div");
  code.className = "account-code";
  code.textContent = "······";

  const right = document.createElement("div");
  right.className = "account-right";

  let bar = null;
  if (account.type === "totp") {
    const ring = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    ring.setAttribute("class", "ring");
    ring.setAttribute("viewBox", "0 0 22 22");
    const track = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    track.setAttribute("class", "track");
    track.setAttribute("cx", "11");
    track.setAttribute("cy", "11");
    track.setAttribute("r", "9");
    bar = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    bar.setAttribute("class", "bar");
    bar.setAttribute("cx", "11");
    bar.setAttribute("cy", "11");
    bar.setAttribute("r", "9");
    bar.setAttribute("stroke-dasharray", String(RING_CIRCUMFERENCE));
    ring.append(track, bar);
    right.append(ring);
  } else {
    const next = document.createElement("button");
    next.textContent = "↻";
    next.title = "Generate the next code";
    next.className = "icon-btn";
    next.addEventListener("click", () => advanceCounter(account.id));
    right.append(next);
  }

  const menu = document.createElement("div");
  menu.className = "row-menu";
  const edit = document.createElement("button");
  edit.textContent = "✎";
  edit.title = "Rename";
  edit.addEventListener("click", () => startEdit(account.id));
  const del = document.createElement("button");
  del.textContent = "🗑";
  del.title = "Delete";
  del.addEventListener("click", () => confirmDelete(account.id, del));
  menu.append(edit, del);
  right.append(menu);

  const copy = () => copyCode(account.id);
  main.addEventListener("click", copy);
  code.addEventListener("click", copy);

  li.append(main, code, right);
  return { el: li, codeEl: code, bar, account, lastStep: null, code: "" };
}

function renderList() {
  const list = $("account-list");
  list.textContent = "";
  state.rows.clear();
  const visible = state.accounts.filter(matchesFilter);
  for (const account of visible) {
    const row = makeRow(account);
    state.rows.set(account.id, row);
    list.append(row.el);
  }
  $("empty-state").hidden = state.accounts.length > 0;
  $("account-list").hidden = state.accounts.length === 0;
  updateSearchVisibility();
  tick();
}

async function tick() {
  const now = Date.now();
  for (const row of state.rows.values()) {
    const account = row.account;
    if (account.type === "hotp") {
      if (row.lastStep !== account.counter) {
        row.lastStep = account.counter;
        const { code } = await generate(account, now);
        row.code = code;
        row.codeEl.textContent = formatCode(code);
      }
      continue;
    }
    const { period, step, remaining } = periodInfo(account, now);
    if (row.lastStep !== step) {
      row.lastStep = step;
      const { code } = await generate(account, now);
      row.code = code;
      row.codeEl.textContent = formatCode(code);
    }
    if (row.bar) {
      const fraction = remaining / period;
      row.bar.style.strokeDashoffset = String(RING_CIRCUMFERENCE * (1 - fraction));
    }
    const expiring = remaining <= 5;
    row.el.classList.toggle("expiring", expiring);
    row.codeEl.classList.toggle("expiring", expiring);
  }
}

function startTicking() {
  if (state.timer) return;
  state.timer = setInterval(() => tick().catch(handleError), 250);
}

function stopTicking() {
  clearInterval(state.timer);
  state.timer = null;
}

async function copyCode(id) {
  const row = state.rows.get(id);
  if (!row || !row.code) return;
  try {
    await navigator.clipboard.writeText(row.code);
    row.el.classList.add("copied");
    setTimeout(() => row.el.classList.remove("copied"), 900);
    toast("Code copied");
  } catch {
    toast("Could not copy - select the code manually");
  }
  vault.touch().catch(() => {});
}

async function advanceCounter(id) {
  try {
    const account = state.accounts.find((a) => a.id === id);
    if (!account) return;
    state.accounts = await vault.updateAccount(id, { counter: (Number(account.counter) || 0) + 1 });
    renderList();
  } catch (error) {
    handleError(error);
  }
}

function startEdit(id) {
  const row = state.rows.get(id);
  if (!row) return;
  state.editingId = id;
  const form = document.createElement("form");
  form.className = "stack";
  form.style.gridColumn = "1 / -1";
  const issuer = document.createElement("input");
  issuer.value = row.account.issuer;
  issuer.placeholder = "Issuer";
  const name = document.createElement("input");
  name.value = row.account.name;
  name.placeholder = "Account name";
  const buttons = document.createElement("div");
  buttons.className = "row-buttons";
  const save = document.createElement("button");
  save.type = "submit";
  save.className = "primary";
  save.textContent = "Save";
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = "Cancel";
  buttons.append(save, cancel);
  form.append(issuer, name, buttons);

  row.el.textContent = "";
  row.el.append(form);
  issuer.focus();

  cancel.addEventListener("click", () => {
    state.editingId = null;
    renderList();
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      state.accounts = await vault.updateAccount(id, { issuer: issuer.value, name: name.value });
      state.editingId = null;
      renderList();
      toast("Saved");
    } catch (error) {
      handleError(error);
    }
  });
}

function confirmDelete(id, button) {
  if (button.dataset.armed === "1") {
    vault
      .deleteAccount(id)
      .then((accounts) => {
        state.accounts = accounts;
        renderList();
        toast("Account deleted");
      })
      .catch(handleError);
    return;
  }
  button.dataset.armed = "1";
  button.textContent = "Sure?";
  button.style.color = "var(--danger)";
  setTimeout(() => {
    button.dataset.armed = "0";
    button.textContent = "🗑";
    button.style.color = "";
  }, 4000);
}

/* -------------------------------------------------------------- add / scan */

// `keepCandidates` lets a multi-part export accumulate: screenshot part 1,
// click Next on the page, screenshot part 2, and add everything in one go.
function resetAddView({ keepCandidates = false } = {}) {
  state.bitmap = null;
  state.selection = null;
  if (!keepCandidates) {
    state.candidates = [];
    state.exportParts = new Map();
    state.lastShot = null;
    state.shotUnchanged = false;
    chrome.storage.session.remove("pendingCandidates").catch(() => {});
    $("candidates-wrap").hidden = true;
    $("candidates").textContent = "";
  }
  $("shot-wrap").hidden = true;
  $("scan-intro").hidden = false;
  $("selection").hidden = true;
  $("btn-grant-capture").hidden = true;
  $("btn-scan-selection").disabled = true;
  setStatus($("scan-status"), "");
  $("manual-error").hidden = true;
  $("form-manual").reset();
  syncManualFields();
}

function truncate(text, max = 60) {
  const clean = String(text).replace(/\s+/g, " ");
  return clean.length > max ? `${clean.slice(0, max)}…` : clean;
}

// `tracker` maps batchId -> { size, parts }. Passing the one in `state` lets a
// multi-QR export be reported across several screenshots ("2 of 3 scanned"),
// rather than re-reporting each screenshot in isolation.
function parseScanned(texts, tracker = new Map()) {
  const accounts = [];
  const notes = [];
  const scannedParts = [];
  const exports_ = tracker;
  for (const text of texts) {
    try {
      if (isMigrationUri(text)) {
        const result = parseMigration(text);
        accounts.push(...result.accounts);
        if (result.batchSize > 1) {
          const key = result.batchId || `size-${result.batchSize}`;
          const entry = exports_.get(key) || { size: result.batchSize, parts: new Set() };
          entry.parts.add(result.batchIndex);
          exports_.set(key, entry);
          scannedParts.push({ index: result.batchIndex, size: result.batchSize });
        }
      } else if (/^otpauth:\/\//i.test(text)) {
        accounts.push(parseOtpauth(text));
      } else {
        notes.push(`Skipped a QR code that is not a 2FA key: "${truncate(text)}"`);
      }
    } catch (error) {
      notes.push(error.message);
    }
  }
  for (const { size, parts } of exports_.values()) {
    const missing = size - parts.size;
    if (missing > 0) {
      notes.push(
        `Scanned ${parts.size} of ${size} QR codes from a Google Authenticator export - scan the remaining ${missing} too.`
      );
    }
  }
  return { accounts, notes, scannedParts };
}

// Keeps the in-progress list across a panel close/reopen - re-arming
// activeTab by clicking the toolbar icon toggles the panel shut, and losing
// half an import to that would be maddening. Session storage is memory-only
// and cleared when Chrome restarts.
function persistCandidates() {
  const payload = state.candidates.length
    ? {
        candidates: state.candidates,
        exportParts: [...state.exportParts.entries()].map(([key, entry]) => [
          key,
          { size: entry.size, parts: [...entry.parts] },
        ]),
      }
    : null;
  const write = payload
    ? chrome.storage.session.set({ pendingCandidates: payload })
    : chrome.storage.session.remove("pendingCandidates");
  write.catch(() => {});
}

function renderCandidateList() {
  const wrap = $("candidates-wrap");
  const list = $("candidates");
  list.textContent = "";
  for (const [index, candidate] of state.candidates.entries()) {
    const li = document.createElement("li");
    li.className = candidate.duplicate ? "candidate dup" : "candidate";
    const check = document.createElement("input");
    check.type = "checkbox";
    check.checked = !candidate.duplicate;
    check.dataset.index = String(index);
    const text = document.createElement("div");
    const title = document.createElement("div");
    title.textContent = displayName(candidate.account);
    const meta = document.createElement("div");
    meta.className = "meta";
    const acc = candidate.account;
    meta.textContent = candidate.duplicate
      ? "Already in your list"
      : `${acc.type.toUpperCase()} · ${acc.algorithm} · ${acc.digits} digits · ${acc.type === "hotp" ? `counter ${acc.counter}` : `${acc.period}s`}`;
    text.append(title, meta);
    li.append(check, text);
    list.append(li);
  }

  const total = state.candidates.length;
  wrap.hidden = total === 0;
  $("btn-add-selected").textContent = total > 1 ? `Add selected (${total} found)` : "Add selected";

  // Point at the next step when part of a multi-QR export is still missing.
  const missing = [...state.exportParts.values()].reduce(
    (sum, entry) => sum + Math.max(0, entry.size - entry.parts.size),
    0
  );
  if (!TABBED) {
    $("btn-capture").textContent = missing
      ? "Screenshot the next QR code"
      : "Screenshot this tab & scan";
    $("shot-hint").textContent = missing
      ? 'The picture below is a still screenshot - click "Next" in the real page itself, then press the blue button above.'
      : "Drag a box around the QR code if it was not found automatically.";
  }
  persistCandidates();
  return missing;
}

function renderCandidates(found, notes, scannedParts = []) {
  const existing = new Set(state.accounts.map(accountKey));
  const alreadyListed = new Set(state.candidates.map((c) => accountKey(c.account)));

  // Merge, so several screenshots in a row build one list.
  let fresh = 0;
  for (const account of found) {
    const key = accountKey(account);
    if (alreadyListed.has(key)) continue;
    alreadyListed.add(key);
    state.candidates.push({ account, duplicate: existing.has(key) });
    fresh++;
  }

  renderCandidateList();
  const total = state.candidates.length;

  const parts = [];
  if (state.shotUnchanged) {
    parts.push(
      "The new screenshot is pixel-for-pixel the same as the last one, so the page is still showing the previous QR code."
    );
  }
  if (fresh) parts.push(`Found ${fresh} account${fresh === 1 ? "" : "s"}.`);
  else if (found.length) {
    const repeat = scannedParts[0];
    parts.push(
      repeat
        ? `This is QR code ${repeat.index + 1} of ${repeat.size} again - its accounts are already in the list.`
        : "Those accounts are already in the list below."
    );
    if (!TABBED) {
      parts.push('Click "Next" on the page so it shows a new QR code, then press the blue button above.');
    }
  }
  if (total > fresh && fresh) parts.push(`${total} ready to add.`);
  if (notes.length) parts.push(notes.join(" "));
  if (!found.length && !notes.length) {
    parts.push("No QR code found. Try dragging a box around just the QR code, or use a sharper image.");
  }
  setStatus($("scan-status"), parts.join(" "), fresh ? "ok" : "error");
  state.shotUnchanged = false;
}

async function showBitmap(bitmap) {
  state.bitmap = bitmap;
  state.selection = null;
  const canvas = $("shot");
  const maxWidth = TABBED ? 680 : Math.max(240, $("shot-wrap").clientWidth || 344);
  const scale = Math.min(1, maxWidth / bitmap.width);
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  canvas.getContext("2d").drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  $("scan-intro").hidden = true;
  $("shot-wrap").hidden = false;
  $("selection").hidden = true;
  $("btn-scan-selection").disabled = true;
  // "Scan whole image" only means anything once a crop box exists - otherwise
  // it just re-reads the screenshot already on screen, which looks like the
  // capture button but does nothing new.
  $("btn-rescan").hidden = true;
}

function scanCurrent(region = null) {
  if (!state.bitmap) return;
  setStatus($("scan-status"), "Scanning…");
  // Let the status paint before the (synchronous) decode work starts.
  setTimeout(() => {
    try {
      const texts = scanBitmap(state.bitmap, { region });
      const { accounts, notes, scannedParts } = parseScanned(texts, state.exportParts);
      renderCandidates(accounts, notes, scannedParts);
    } catch (error) {
      setStatus($("scan-status"), error.message, "error");
    }
  }, 16);
}

// Scans several images in one go, so all the QR codes of a split export can be
// dropped in together. One Google Authenticator QR holds at most 10 accounts,
// so getting all of them always means getting all of the codes in front of us.
async function useImageSources(sources) {
  const list = [...sources];
  if (!list.length) return;
  const texts = [];
  let lastBitmap = null;
  let failed = 0;

  for (const [index, source] of list.entries()) {
    setStatus(
      $("scan-status"),
      list.length > 1 ? `Scanning image ${index + 1} of ${list.length}…` : "Scanning…"
    );
    await delay(16); // let the status paint before the synchronous decode
    try {
      const bitmap = await loadBitmap(source);
      lastBitmap = bitmap;
      for (const text of scanBitmap(bitmap)) {
        if (!texts.includes(text)) texts.push(text);
      }
    } catch {
      failed++;
    }
  }

  if (lastBitmap) await showBitmap(lastBitmap);
  const { accounts, notes, scannedParts } = parseScanned(texts, state.exportParts);
  if (failed) notes.push(`${failed} image${failed === 1 ? "" : "s"} could not be read.`);
  renderCandidates(accounts, notes, scannedParts);
}

async function useImageSource(source) {
  await useImageSources([source]);
}

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function captureTab() {
  $("btn-grant-capture").hidden = true;
  try {
    // Capture the window the side panel belongs to, not whichever window
    // happens to be last focused.
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const windowId = tab ? tab.windowId : undefined;
    const shoot = () => chrome.tabs.captureVisibleTab(windowId, { format: "png" });

    let dataUrl = await shoot();
    // A page that fades or slides between QR codes can still be showing the
    // previous one at the moment of capture, so retry instead of rescanning a
    // picture we have already read. (captureVisibleTab is rate limited, hence
    // the generous wait.)
    for (let attempt = 0; attempt < 2 && dataUrl === state.lastShot; attempt++) {
      setStatus($("scan-status"), "Page looks unchanged - waiting a moment and trying again…");
      await delay(900);
      dataUrl = await shoot();
    }
    state.shotUnchanged = dataUrl === state.lastShot;
    state.lastShot = dataUrl;
    await useImageSource(dataUrl);
  } catch (error) {
    const blocked = /chrome:\/\/|extension|Web Store|cannot be scripted/i.test(error.message);
    if (blocked) {
      setStatus(
        $("scan-status"),
        `Chrome will not let any extension screenshot this page (${error.message}). Open the QR code on a normal page, or paste an image instead.`,
        "error"
      );
      return;
    }
    // Usually "activeTab permission not in effect": the grant from the last
    // toolbar click is dropped as soon as the page navigates, which a
    // multi-step export wizard does on every "Next". Re-arming by clicking the
    // toolbar icon would toggle this panel shut, so the standing permission is
    // the button to offer here.
    setStatus(
      $("scan-status"),
      `Screenshot access expired (${error.message}) - the page navigated, which ends Chrome's one-tab permission. Press the button below to allow screenshots on any site; nothing found so far is lost.`,
      "error"
    );
    $("btn-grant-capture").hidden = false;
  }
}

async function grantCapturePermission() {
  try {
    const granted = await chrome.permissions.request({ origins: ["<all_urls>"] });
    if (!granted) {
      setStatus($("scan-status"), "Permission declined - click the extension icon to re-arm instead.", "error");
      return;
    }
    $("btn-grant-capture").hidden = true;
    await captureTab();
  } catch (error) {
    setStatus($("scan-status"), error.message, "error");
  }
}

function setupSelection() {
  const canvas = $("shot");
  const box = $("selection");
  let dragging = false;
  let startX = 0;
  let startY = 0;

  const toCanvasPoint = (event) => {
    const rect = canvas.getBoundingClientRect();
    return {
      x: Math.min(Math.max(event.clientX - rect.left, 0), rect.width),
      y: Math.min(Math.max(event.clientY - rect.top, 0), rect.height),
      rect,
    };
  };

  canvas.addEventListener("pointerdown", (event) => {
    if (!state.bitmap) return;
    dragging = true;
    canvas.setPointerCapture(event.pointerId);
    const point = toCanvasPoint(event);
    startX = point.x;
    startY = point.y;
    box.hidden = false;
    box.style.left = `${startX}px`;
    box.style.top = `${startY}px`;
    box.style.width = "0px";
    box.style.height = "0px";
  });

  canvas.addEventListener("pointermove", (event) => {
    if (!dragging) return;
    const point = toCanvasPoint(event);
    const left = Math.min(startX, point.x);
    const top = Math.min(startY, point.y);
    box.style.left = `${left}px`;
    box.style.top = `${top}px`;
    box.style.width = `${Math.abs(point.x - startX)}px`;
    box.style.height = `${Math.abs(point.y - startY)}px`;
  });

  const finish = (event) => {
    if (!dragging) return;
    dragging = false;
    const point = toCanvasPoint(event);
    const rect = point.rect;
    const ratioX = state.bitmap.width / rect.width;
    const ratioY = state.bitmap.height / rect.height;
    const width = Math.abs(point.x - startX);
    const height = Math.abs(point.y - startY);
    if (width < 12 || height < 12) {
      box.hidden = true;
      state.selection = null;
      $("btn-scan-selection").disabled = true;
      return;
    }
    state.selection = {
      x: Math.round(Math.min(startX, point.x) * ratioX),
      y: Math.round(Math.min(startY, point.y) * ratioY),
      width: Math.round(width * ratioX),
      height: Math.round(height * ratioY),
    };
    $("btn-scan-selection").disabled = false;
    $("btn-rescan").hidden = false;
    scanCurrent(state.selection);
  };

  canvas.addEventListener("pointerup", finish);
  canvas.addEventListener("pointercancel", () => {
    dragging = false;
  });
}

async function addSelectedCandidates() {
  const checks = [...$("candidates").querySelectorAll("input[type=checkbox]")];
  const chosen = checks
    .filter((check) => check.checked)
    .map((check) => state.candidates[Number(check.dataset.index)].account);
  if (!chosen.length) {
    toast("Nothing selected");
    return;
  }
  try {
    state.accounts = await vault.addAccounts(chosen);
    renderList();
    showView("list");
    resetAddView();
    toast(`Added ${chosen.length} account${chosen.length === 1 ? "" : "s"}`);
  } catch (error) {
    handleError(error);
  }
}

function syncManualFields() {
  const isHotp = $("m-type").value === "hotp";
  $("m-period-label").hidden = isHotp;
  $("m-counter-label").hidden = !isHotp;
}

/* ------------------------------------------------------------- clipboard /
   drag and drop                                                             */

function setupImageInput() {
  const dropzone = $("dropzone");
  ["dragenter", "dragover"].forEach((type) =>
    dropzone.addEventListener(type, (event) => {
      event.preventDefault();
      dropzone.classList.add("over");
    })
  );
  ["dragleave", "drop"].forEach((type) =>
    dropzone.addEventListener(type, () => dropzone.classList.remove("over"))
  );
  dropzone.addEventListener("drop", (event) => {
    event.preventDefault();
    const files = [...(event.dataTransfer?.files || [])].filter((f) => f.type.startsWith("image/"));
    if (files.length) useImageSources(files);
    else setStatus($("scan-status"), "That drop did not contain an image.", "error");
  });
  dropzone.addEventListener("click", () => $("file-input").click());

  document.addEventListener("paste", (event) => {
    if ($("view-add").hidden) return;
    const item = [...(event.clipboardData?.items || [])].find((i) => i.type.startsWith("image/"));
    if (!item) return;
    event.preventDefault();
    const file = item.getAsFile();
    if (file) useImageSource(file);
  });

  $("file-input").addEventListener("change", (event) => {
    const files = [...event.target.files].filter((f) => f.type.startsWith("image/"));
    event.target.value = "";
    if (files.length) useImageSources(files);
  });
}

/* ----------------------------------------------------------------- backup */

function download(filename, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 15000);
}

function stamp() {
  return new Date().toISOString().slice(0, 10);
}

async function importText(text, passphrase = "") {
  const trimmed = text.trim();
  if (!trimmed) throw new Error("Nothing to import.");
  let found = [];
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    const parsed = JSON.parse(trimmed);
    if (isEncryptedBackup(parsed)) {
      found = await decryptBackup(parsed, passphrase);
    } else {
      const list = Array.isArray(parsed) ? parsed : parsed.accounts;
      if (!Array.isArray(list)) throw new Error("JSON backup has no accounts array.");
      found = list.map(normalizeAccount);
    }
  } else {
    const lines = trimmed.split(/[\r\n]+/).map((line) => line.trim()).filter(Boolean);
    const { accounts, notes } = parseScanned(lines);
    found = accounts;
    if (!found.length) throw new Error(notes[0] || "No otpauth:// lines found.");
  }
  const existing = new Set(state.accounts.map(accountKey));
  const fresh = found.filter((account) => !existing.has(accountKey(account)));
  state.accounts = await vault.addAccounts(fresh);
  renderList();
  return { added: fresh.length, skipped: found.length - fresh.length };
}

/* ----------------------------------------------------------- auto backup */

function describeWhen(iso) {
  if (!iso) return "never";
  const then = new Date(iso);
  const minutes = Math.round((Date.now() - then.getTime()) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? "" : "s"} ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  return then.toLocaleDateString();
}

async function renderSyncCard() {
  const meta = await vault.getMeta();
  const descriptor = await readSyncStatus();
  $("sync-toggle").checked = Boolean(meta.syncBackup);

  const parts = [];
  if (meta.syncLastError) {
    parts.push(`Last backup failed: ${meta.syncLastError}`);
  } else if (meta.syncBackup && descriptor) {
    const kb = (descriptor.bytes / 1024).toFixed(1);
    parts.push(
      `Backed up ${describeWhen(descriptor.updated)} · ${descriptor.count} account${descriptor.count === 1 ? "" : "s"} · ${kb} KB.`
    );
  } else if (meta.syncBackup) {
    parts.push("Waiting for the first backup.");
  } else if (descriptor) {
    parts.push(`Chrome Sync holds a backup from ${describeWhen(descriptor.updated)} (${descriptor.count} accounts).`);
  } else {
    parts.push("Off. Switch on to copy your accounts to Chrome Sync after every change.");
  }

  // Say plainly what is in the cloud. This must describe the copy that is
  // actually stored (descriptor.enc), never the local vault's state - those
  // disagree whenever the passphrase changed after the last backup ran.
  const cloudEncrypted = descriptor ? descriptor.enc : meta.encrypted;
  if (meta.syncBackup || descriptor) {
    parts.push(
      cloudEncrypted
        ? "Encrypted with your passphrase: Chrome holds an unreadable blob."
        : "Stored readable - anyone with your Google account can read these secrets. Set a passphrase above to encrypt them."
    );
  }
  if (descriptor && descriptor.enc !== meta.encrypted && meta.syncBackup) {
    parts.push("The next change will rewrite it to match your current passphrase setting.");
  }
  $("sync-state").textContent = parts.join(" ");
  $("sync-state").className = cloudEncrypted || !(meta.syncBackup || descriptor) ? "hint" : "hint warn";
  $("btn-sync-restore").hidden = !descriptor;
}

async function restoreFromSync(passphrase) {
  const backup = await readSyncBackup();
  let accounts;
  if (backup.enc) {
    accounts = await vault.decryptBackupBlob(backup.kdf, backup.blob, passphrase);
  } else {
    const parsed = JSON.parse(backup.payload);
    if (!Array.isArray(parsed)) throw new Error("This backup does not contain an account list.");
    accounts = parsed.map(normalizeAccount);
  }
  const existing = new Set(state.accounts.map(accountKey));
  const fresh = accounts.filter((account) => !existing.has(accountKey(account)));
  state.accounts = await vault.addAccounts(fresh);
  renderList();
  // This machine restored from the backup, so it should keep it current too -
  // otherwise changes made here would never reach the other machines.
  await vault.setSyncBackupEnabled(true);
  return { added: fresh.length, skipped: accounts.length - fresh.length };
}

/* --------------------------------------------------------------- settings */

async function renderSettings() {
  const status = await vault.status();
  $("pass-state").textContent = status.encrypted
    ? "Accounts are encrypted with your passphrase."
    : "Accounts are stored unencrypted in Chrome's extension storage. Set a passphrase to encrypt them.";
  $("pass-current").hidden = !status.encrypted;
  $("btn-remove-pass").hidden = !status.encrypted;
  $("btn-save-pass").textContent = status.encrypted ? "Change passphrase" : "Set passphrase";
  $("autolock-label").hidden = !status.encrypted;

  const select = $("autolock");
  if (!select.options.length) {
    for (const choice of AUTOLOCK_CHOICES) {
      const option = document.createElement("option");
      option.value = String(choice.value);
      option.textContent = choice.label;
      select.append(option);
    }
  }
  select.value = String(status.autoLockMinutes);
  $("pass-error").hidden = true;
  $("backup-pass").value = ""; // never leave a passphrase sitting in the field
  $("sync-pass").value = "";
  $("sync-restore-row").hidden = true;
  setStatus($("backup-status"), "");
  setStatus($("sync-status"), "");
  await renderSyncCard();
}

/* ------------------------------------------------------------------- boot */

async function loadAndRender() {
  state.accounts = await vault.loadAccounts();
  renderList();
  showView("list");
}

async function refreshLockUi() {
  const status = await vault.status();
  $("btn-lock").hidden = !status.encrypted;
}

async function init() {
  if (TABBED) {
    document.body.classList.add("tabbed");
    $("btn-expand").hidden = true;
    $("btn-capture").hidden = true;
    $("capture-actions").hidden = true;
    $("paste-hint").textContent =
      "Tip: tab screenshots are only available from the side panel. Here, paste or drop an image instead.";
  } else if (PANEL) {
    document.body.classList.add("panel");
    $("paste-hint").textContent =
      "The panel stays open while you use the page: screenshot, click Next, screenshot again. Accounts add up until you press Add selected.";
  }

  setupSelection();
  setupImageInput();
  wireEvents();

  const status = await vault.status();
  await refreshLockUi();
  if (status.encrypted && !status.unlocked) {
    showView("unlock");
    $("unlock-pass").focus();
    return;
  }
  await loadAndRender();
  if (!(await consumePendingImage())) await restoreCandidates();
}

// Bring back a half-finished import after the panel was closed and reopened.
async function restoreCandidates() {
  const stored = await chrome.storage.session.get("pendingCandidates");
  const pending = stored.pendingCandidates;
  if (!pending?.candidates?.length) return false;

  state.candidates = pending.candidates;
  state.exportParts = new Map(
    (pending.exportParts || []).map(([key, entry]) => [key, { size: entry.size, parts: new Set(entry.parts) }])
  );
  showView("add");
  resetAddView({ keepCandidates: true });
  const missing = renderCandidateList();
  const count = state.candidates.length;
  setStatus(
    $("scan-status"),
    `Carried over ${count} account${count === 1 ? "" : "s"} found earlier. ` +
      (missing
        ? `Screenshot the remaining ${missing} QR code${missing === 1 ? "" : "s"}, or press Add selected to save these.`
        : "Press Add selected to save them."),
    "ok"
  );
  return true;
}

// An image handed over by the "Scan QR code" context-menu item. The panel may
// already be open when that happens, so this also runs on a storage change.
async function consumePendingImage() {
  const stored = await chrome.storage.session.get("pendingImage");
  const pending = stored.pendingImage;
  if (!pending) return false;
  await chrome.storage.session.remove("pendingImage");
  showView("add");
  resetAddView({ keepCandidates: true });
  if (pending.error) {
    setStatus($("scan-status"), pending.error, "error");
    return true;
  }
  await useImageSource(pending.dataUrl);
  return true;
}

function wireEvents() {
  $("btn-expand").addEventListener("click", () => {
    chrome.tabs.create({ url: chrome.runtime.getURL("app.html?view=tab") });
    if (!PANEL) window.close();
  });

  // The side panel stays open, so a context-menu scan has to arrive live.
  chrome.storage.session.onChanged?.addListener((changes) => {
    if (changes.pendingImage?.newValue) consumePendingImage().catch(handleError);
  });

  $("btn-lock").addEventListener("click", async () => {
    await vault.lock();
    stopTicking();
    showView("unlock");
    $("unlock-pass").value = "";
    $("unlock-pass").focus();
  });

  $("btn-settings").addEventListener("click", async () => {
    await renderSettings();
    showView("settings");
  });

  for (const button of document.querySelectorAll("[data-back]")) {
    button.addEventListener("click", async () => {
      resetAddView();
      try {
        await loadAndRender();
      } catch (error) {
        handleError(error);
      }
    });
  }

  $("form-unlock").addEventListener("submit", async (event) => {
    event.preventDefault();
    const error = $("unlock-error");
    error.hidden = true;
    try {
      await vault.unlock($("unlock-pass").value);
      $("unlock-pass").value = "";
      await refreshLockUi();
      await loadAndRender();
      if (!(await consumePendingImage())) await restoreCandidates();
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    }
  });

  $("search").addEventListener("input", (event) => {
    state.filter = event.target.value.trim().toLowerCase();
    renderList();
  });

  $("btn-add").addEventListener("click", () => {
    resetAddView();
    showView("add");
  });

  $("btn-capture").addEventListener("click", captureTab);
  $("btn-grant-capture").addEventListener("click", grantCapturePermission);
  $("btn-choose").addEventListener("click", () => $("file-input").click());
  $("btn-rescan").addEventListener("click", () => {
    $("selection").hidden = true;
    state.selection = null;
    $("btn-scan-selection").disabled = true;
    $("btn-rescan").hidden = true;
    scanCurrent();
  });
  $("btn-scan-selection").addEventListener("click", () => scanCurrent(state.selection));
  // Keeps what has been found so far - the next screenshot adds to it.
  $("btn-discard").addEventListener("click", () => resetAddView({ keepCandidates: true }));
  $("btn-add-selected").addEventListener("click", addSelectedCandidates);
  $("m-type").addEventListener("change", syncManualFields);

  $("form-manual").addEventListener("submit", async (event) => {
    event.preventDefault();
    const error = $("manual-error");
    error.hidden = true;
    try {
      const account = normalizeAccount({
        type: $("m-type").value,
        issuer: $("m-issuer").value,
        name: $("m-name").value,
        secret: $("m-secret").value,
        algorithm: $("m-algorithm").value,
        digits: Number($("m-digits").value),
        period: Number($("m-period").value),
        counter: Number($("m-counter").value),
      });
      if (!account.issuer && !account.name) throw new Error("Give the account an issuer or a name.");
      state.accounts = await vault.addAccounts([account]);
      renderList();
      showView("list");
      resetAddView();
      toast("Account added");
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    }
  });

  $("form-pass").addEventListener("submit", async (event) => {
    event.preventDefault();
    const error = $("pass-error");
    error.hidden = true;
    const next = $("pass-new").value;
    try {
      if (next !== $("pass-confirm").value) throw new Error("The two passphrases do not match.");
      const status = await vault.status();
      if (status.encrypted) await vault.unlock($("pass-current").value);
      await vault.setPassphrase(next);
      $("form-pass").reset();
      await renderSettings();
      await refreshLockUi();
      toast("Passphrase saved");
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    }
  });

  $("btn-remove-pass").addEventListener("click", async () => {
    const error = $("pass-error");
    error.hidden = true;
    try {
      await vault.removePassphrase($("pass-current").value);
      $("form-pass").reset();
      await renderSettings();
      await refreshLockUi();
      toast("Passphrase removed");
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    }
  });

  $("autolock").addEventListener("change", async (event) => {
    await vault.setAutoLockMinutes(Number(event.target.value));
    toast("Auto-lock updated");
  });

  $("sync-toggle").addEventListener("change", async (event) => {
    const wanted = event.target.checked;
    setStatus($("sync-status"), "");
    try {
      await vault.setSyncBackupEnabled(wanted);
      const meta = await vault.getMeta();
      setStatus(
        $("sync-status"),
        wanted
          ? meta.encrypted
            ? "Auto backup is on. Every change is mirrored to Chrome Sync, encrypted with your passphrase."
            : "Auto backup is on. Every change is mirrored to Chrome Sync - unencrypted, because no passphrase is set."
          : "Auto backup is off and the copy in Chrome Sync has been deleted.",
        wanted && !meta.encrypted ? "" : "ok"
      );
    } catch (error) {
      event.target.checked = !wanted; // the toggle must reflect what actually happened
      setStatus($("sync-status"), error.message, "error");
    }
    await renderSyncCard();
  });

  $("btn-sync-restore").addEventListener("click", async () => {
    setStatus($("sync-status"), "");
    const descriptor = await readSyncStatus();
    if (descriptor && !descriptor.enc) {
      // Nothing to unlock: restore straight away rather than asking for a
      // passphrase that was never used.
      $("btn-sync-restore-go").click();
      return;
    }
    $("sync-restore-row").hidden = false;
    $("sync-pass").focus();
  });

  $("btn-sync-restore-cancel").addEventListener("click", () => {
    $("sync-restore-row").hidden = true;
    $("sync-pass").value = "";
  });

  $("btn-sync-restore-go").addEventListener("click", async () => {
    setStatus($("sync-status"), "Restoring…");
    try {
      const result = await restoreFromSync($("sync-pass").value);
      $("sync-pass").value = "";
      $("sync-restore-row").hidden = true;
      const skipped = result.skipped ? `, skipped ${result.skipped} already here` : "";
      setStatus(
        $("sync-status"),
        `Restored ${result.added} account${result.added === 1 ? "" : "s"}${skipped}.`,
        "ok"
      );
      await renderSyncCard();
    } catch (error) {
      setStatus($("sync-status"), error.message, "error");
    }
  });

  $("btn-export-encrypted").addEventListener("click", async () => {
    try {
      const accounts = await vault.loadAccounts();
      const envelope = await encryptBackup(accounts, $("backup-pass").value);
      download(
        `authenticator-code-${stamp()}.encrypted.json`,
        JSON.stringify(envelope, null, 2),
        "application/json"
      );
      setStatus(
        $("backup-status"),
        `Encrypted backup of ${accounts.length} account${accounts.length === 1 ? "" : "s"} downloaded. Keep the passphrase safe - the file is useless without it.`,
        "ok"
      );
    } catch (error) {
      setStatus($("backup-status"), error.message, "error");
    }
  });

  $("btn-export-txt").addEventListener("click", async () => {
    try {
      const accounts = await vault.loadAccounts();
      if (!accounts.length) throw new Error("No accounts to export.");
      download(`authenticator-code-${stamp()}.txt`, accounts.map(buildOtpauth).join("\n") + "\n");
      setStatus($("backup-status"), `Exported ${accounts.length} accounts.`, "ok");
    } catch (error) {
      setStatus($("backup-status"), error.message, "error");
    }
  });

  $("btn-export-json").addEventListener("click", async () => {
    try {
      const accounts = await vault.loadAccounts();
      if (!accounts.length) throw new Error("No accounts to export.");
      const payload = { app: "snap-authenticator", version: 1, exported: new Date().toISOString(), accounts };
      download(`authenticator-code-${stamp()}.json`, JSON.stringify(payload, null, 2), "application/json");
      setStatus($("backup-status"), `Exported ${accounts.length} accounts.`, "ok");
    } catch (error) {
      setStatus($("backup-status"), error.message, "error");
    }
  });

  $("btn-import-text").addEventListener("click", async () => {
    try {
      const result = await importText($("import-text").value, $("backup-pass").value);
      $("import-text").value = "";
      setStatus(
        $("backup-status"),
        `Imported ${result.added} account${result.added === 1 ? "" : "s"}${result.skipped ? `, skipped ${result.skipped} duplicate(s)` : ""}.`,
        "ok"
      );
    } catch (error) {
      setStatus($("backup-status"), error.message, "error");
    }
  });

  $("btn-import-file").addEventListener("click", () => $("backup-input").click());
  $("backup-input").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (!file) return;
    try {
      const result = await importText(await file.text(), $("backup-pass").value);
      setStatus(
        $("backup-status"),
        `Imported ${result.added} account${result.added === 1 ? "" : "s"}${result.skipped ? `, skipped ${result.skipped} duplicate(s)` : ""}.`,
        "ok"
      );
    } catch (error) {
      setStatus($("backup-status"), error.message, "error");
    }
  });

  $("btn-erase").addEventListener("click", async (event) => {
    const button = event.currentTarget;
    if (button.dataset.armed !== "1") {
      button.dataset.armed = "1";
      button.textContent = "Click again to erase everything, sync backup included";
      setTimeout(() => {
        button.dataset.armed = "0";
        button.textContent = "Erase all accounts";
      }, 5000);
      return;
    }
    await clearSyncBackup(); // leaving ciphertext in the Google account would betray "erase everything"
    await chrome.storage.local.clear();
    await chrome.storage.session.clear();
    state.accounts = [];
    button.dataset.armed = "0";
    button.textContent = "Erase all accounts";
    await renderSettings();
    await refreshLockUi();
    renderList();
    toast("All accounts erased");
  });

  // Keep a popup and an open tab in sync.
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local" || state.editingId) return;
    if (!("accounts" in changes || "blob" in changes)) return;
    if (!$("view-list").hidden) {
      vault
        .loadAccounts()
        .then((accounts) => {
          state.accounts = accounts;
          renderList();
        })
        .catch(() => {});
    }
  });
}

init().catch(handleError);
