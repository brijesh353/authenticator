// Account storage. Secrets live in chrome.storage.local; when the user sets a
// passphrase the whole account list is encrypted with AES-GCM and the derived
// key is cached in chrome.storage.session (memory only, cleared when Chrome
// restarts) so the popup does not ask for it on every open.
import { normalizeAccount } from "./otpauth.js";
import { writeSyncBackup, clearSyncBackup } from "./syncbackup.js";

const META_KEY = "meta";
const ACCOUNTS_KEY = "accounts";
const BLOB_KEY = "blob";
const SESSION_KEY = "sessionKey";
export const PBKDF2_ITERATIONS = 310000;
const DEFAULT_AUTOLOCK_MINUTES = 15;

export const AUTOLOCK_CHOICES = [
  { value: 1, label: "1 minute" },
  { value: 5, label: "5 minutes" },
  { value: 15, label: "15 minutes" },
  { value: 60, label: "1 hour" },
  { value: 0, label: "Until Chrome restarts" },
];

export class LockedError extends Error {
  constructor() {
    super("Vault is locked.");
    this.name = "LockedError";
  }
}

const toB64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export async function getMeta() {
  const stored = await chrome.storage.local.get(META_KEY);
  return {
    version: 1,
    encrypted: false,
    autoLockMinutes: DEFAULT_AUTOLOCK_MINUTES,
    kdf: null,
    syncBackup: false,
    syncLastAt: null,
    syncLastError: null,
    ...(stored[META_KEY] || {}),
  };
}

async function setMeta(patch) {
  const meta = { ...(await getMeta()), ...patch };
  await chrome.storage.local.set({ [META_KEY]: meta });
  return meta;
}

// Exported so encrypted backup files use exactly the same KDF as the vault.
export async function deriveKey(passphrase, saltBytes, iterations = PBKDF2_ITERATIONS) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

async function cacheKey(key, autoLockMinutes) {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  const expires = autoLockMinutes > 0 ? Date.now() + autoLockMinutes * 60000 : 0;
  await chrome.storage.session.set({ [SESSION_KEY]: { jwk, expires } });
}

async function cachedKey() {
  const stored = await chrome.storage.session.get(SESSION_KEY);
  const entry = stored[SESSION_KEY];
  if (!entry) return null;
  if (entry.expires && Date.now() > entry.expires) {
    await chrome.storage.session.remove(SESSION_KEY);
    return null;
  }
  return crypto.subtle.importKey("jwk", entry.jwk, { name: "AES-GCM" }, true, ["encrypt", "decrypt"]);
}

// Push back the auto-lock deadline; called whenever the user interacts.
export async function touch() {
  const stored = await chrome.storage.session.get(SESSION_KEY);
  const entry = stored[SESSION_KEY];
  if (!entry || !entry.expires) return;
  const { autoLockMinutes } = await getMeta();
  if (autoLockMinutes > 0) {
    entry.expires = Date.now() + autoLockMinutes * 60000;
    await chrome.storage.session.set({ [SESSION_KEY]: entry });
  }
}

export async function status() {
  const meta = await getMeta();
  if (!meta.encrypted) return { encrypted: false, unlocked: true, autoLockMinutes: meta.autoLockMinutes };
  return {
    encrypted: true,
    unlocked: Boolean(await cachedKey()),
    autoLockMinutes: meta.autoLockMinutes,
  };
}

async function decryptAccounts(key) {
  const stored = await chrome.storage.local.get(BLOB_KEY);
  const blob = stored[BLOB_KEY];
  if (!blob) return [];
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromB64(blob.iv) },
    key,
    fromB64(blob.ct)
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

async function encryptAccounts(key, accounts) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(JSON.stringify(accounts))
  );
  await chrome.storage.local.set({ [BLOB_KEY]: { iv: toB64(iv), ct: toB64(ct) } });
}

export async function unlock(passphrase) {
  const meta = await getMeta();
  if (!meta.encrypted) return true;
  const key = await deriveKey(passphrase, fromB64(meta.kdf.salt));
  try {
    await decryptAccounts(key); // verifies the passphrase
  } catch {
    throw new Error("Wrong passphrase.");
  }
  await cacheKey(key, meta.autoLockMinutes);
  return true;
}

export async function lock() {
  await chrome.storage.session.remove(SESSION_KEY);
}

export async function loadAccounts() {
  const meta = await getMeta();
  if (!meta.encrypted) {
    const stored = await chrome.storage.local.get(ACCOUNTS_KEY);
    return stored[ACCOUNTS_KEY] || [];
  }
  const key = await cachedKey();
  if (!key) throw new LockedError();
  return decryptAccounts(key);
}

export async function saveAccounts(accounts) {
  const meta = await getMeta();
  if (!meta.encrypted) {
    await chrome.storage.local.set({ [ACCOUNTS_KEY]: accounts });
    await mirrorToSync(accounts.length);
    return;
  }
  const key = await cachedKey();
  if (!key) throw new LockedError();
  await encryptAccounts(key, accounts);
  await mirrorToSync(accounts.length);
}

/* ------------------------------------------------- automatic sync backup */

// Copies the vault into chrome.storage.sync after every change, so another
// machine can restore it. With a passphrase set the ciphertext travels and
// restoring asks for it; without one the account list travels as JSON and
// restoring needs nothing. Never throws into the caller: a failed backup must
// not lose the account change that triggered it.
export async function mirrorToSync(count) {
  const meta = await getMeta();
  if (!meta.syncBackup) return null;
  try {
    let descriptor;
    if (meta.encrypted) {
      const stored = await chrome.storage.local.get(BLOB_KEY);
      const blob = stored[BLOB_KEY];
      if (!blob) return null;
      descriptor = await writeSyncBackup({
        payload: blob.ct,
        enc: true,
        iv: blob.iv,
        kdf: meta.kdf,
        count,
      });
    } else {
      const stored = await chrome.storage.local.get(ACCOUNTS_KEY);
      const accounts = stored[ACCOUNTS_KEY] || [];
      descriptor = await writeSyncBackup({
        payload: JSON.stringify(accounts),
        enc: false,
        count: accounts.length,
      });
    }
    await setMeta({ syncLastAt: descriptor.updated, syncLastError: null });
    return descriptor;
  } catch (error) {
    await setMeta({ syncLastError: error.message });
    return null;
  }
}

export async function setSyncBackupEnabled(enabled) {
  await setMeta({ syncBackup: Boolean(enabled), syncLastError: null });
  if (!enabled) {
    await clearSyncBackup();
    await setMeta({ syncLastAt: null });
    return null;
  }
  const accounts = await loadAccounts();
  const descriptor = await mirrorToSync(accounts.length);
  const after = await getMeta();
  if (after.syncLastError) throw new Error(after.syncLastError);
  return descriptor;
}

/** Decrypts a backup blob with an arbitrary passphrase (used when restoring). */
export async function decryptBackupBlob(kdf, blob, passphrase) {
  if (!passphrase) throw new Error("Enter the passphrase this backup was made with.");
  const key = await deriveKey(passphrase, fromB64(kdf.salt), Number(kdf.iterations) || PBKDF2_ITERATIONS);
  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(blob.iv) }, key, fromB64(blob.ct));
  } catch {
    throw new Error("Wrong passphrase for this backup.");
  }
  const accounts = JSON.parse(new TextDecoder().decode(plaintext));
  if (!Array.isArray(accounts)) throw new Error("This backup does not contain an account list.");
  return accounts.map(normalizeAccount);
}

export async function setPassphrase(passphrase) {
  if (!passphrase || passphrase.length < 6) throw new Error("Use at least 6 characters.");
  const accounts = await loadAccounts();
  const meta = await getMeta();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKey(passphrase, salt);
  await encryptAccounts(key, accounts);
  await chrome.storage.local.remove(ACCOUNTS_KEY);
  await setMeta({ encrypted: true, kdf: { salt: toB64(salt), iterations: PBKDF2_ITERATIONS } });
  await cacheKey(key, meta.autoLockMinutes);
  // New salt and ciphertext: whatever sync holds is now undecryptable.
  await mirrorToSync(accounts.length);
}

export async function removePassphrase(passphrase) {
  const meta = await getMeta();
  if (!meta.encrypted) return;
  await unlock(passphrase); // throws on a wrong passphrase
  const accounts = await loadAccounts();
  await chrome.storage.local.set({ [ACCOUNTS_KEY]: accounts });
  await chrome.storage.local.remove(BLOB_KEY);
  await setMeta({ encrypted: false, kdf: null });
  await lock();
  // The backup keeps running, but there is no longer any ciphertext to mirror,
  // so from here it carries the account list in the clear.
  await mirrorToSync(accounts.length);
}

export async function setAutoLockMinutes(minutes) {
  await setMeta({ autoLockMinutes: Number(minutes) });
  await touch();
}

export async function addAccounts(newAccounts) {
  const accounts = await loadAccounts();
  const merged = accounts.concat(newAccounts.map(normalizeAccount));
  await saveAccounts(merged);
  return merged;
}

export async function updateAccount(id, patch) {
  const accounts = await loadAccounts();
  const next = accounts.map((a) => (a.id === id ? normalizeAccount({ ...a, ...patch, id }) : a));
  await saveAccounts(next);
  return next;
}

export async function deleteAccount(id) {
  const accounts = await loadAccounts();
  const next = accounts.filter((a) => a.id !== id);
  await saveAccounts(next);
  return next;
}

export async function reorderAccounts(ids) {
  const accounts = await loadAccounts();
  const byId = new Map(accounts.map((a) => [a.id, a]));
  const next = ids.map((id) => byId.get(id)).filter(Boolean);
  for (const account of accounts) if (!ids.includes(account.id)) next.push(account);
  await saveAccounts(next);
  return next;
}
