// Automatic backup into chrome.storage.sync.
//
// What travels is exactly the ciphertext that already sits in local storage:
// the AES-256-GCM blob plus the PBKDF2 parameters needed to re-derive the key
// from the passphrase. Chrome (and Google) therefore hold an opaque blob and
// never a secret, an issuer or an account name.
//
// Sync caps a single item at 8 KB, so the ciphertext is split across numbered
// chunks and reassembled on restore.

const META_KEY = "bk_meta";
const CHUNK_PREFIX = "bk_";
const CHUNK_CHARS = 6000; // well under QUOTA_BYTES_PER_ITEM (8192)
const MAX_CHUNKS = 15; // 90 000 chars, leaving headroom under QUOTA_BYTES (102 400)

export const SYNC_CAPACITY_CHARS = CHUNK_CHARS * MAX_CHUNKS;

const chunkKey = (index) => `${CHUNK_PREFIX}${index}`;
const allChunkKeys = () => Array.from({ length: MAX_CHUNKS }, (_, i) => chunkKey(i));

/** The backup's descriptor, or null when sync holds no backup. */
export async function readSyncStatus() {
  try {
    const stored = await chrome.storage.sync.get(META_KEY);
    return stored[META_KEY] || null;
  } catch {
    return null; // sync unavailable (policy, offline profile); not an error here
  }
}

export async function writeSyncBackup({ kdf, blob, count }) {
  const ciphertext = blob.ct;
  if (ciphertext.length > SYNC_CAPACITY_CHARS) {
    throw new Error(
      "Too many accounts to fit in Chrome Sync. Use Download encrypted backup instead."
    );
  }

  const chunks = [];
  for (let at = 0; at < ciphertext.length; at += CHUNK_CHARS) {
    chunks.push(ciphertext.slice(at, at + CHUNK_CHARS));
  }

  const descriptor = {
    v: 1,
    kdf,
    iv: blob.iv,
    chunks: chunks.length,
    bytes: ciphertext.length,
    count,
    updated: new Date().toISOString(),
  };

  const items = { [META_KEY]: descriptor };
  chunks.forEach((chunk, index) => {
    items[chunkKey(index)] = chunk;
  });
  await chrome.storage.sync.set(items);

  // A shorter backup than last time leaves orphan chunks behind.
  const stale = allChunkKeys().slice(chunks.length);
  if (stale.length) await chrome.storage.sync.remove(stale);

  return descriptor;
}

/** Reassembles the stored ciphertext; decrypting it needs the passphrase. */
export async function readSyncBackup() {
  const descriptor = await readSyncStatus();
  if (!descriptor) throw new Error("Chrome Sync holds no backup for this extension.");

  const keys = Array.from({ length: descriptor.chunks }, (_, i) => chunkKey(i));
  const stored = await chrome.storage.sync.get(keys);

  let ciphertext = "";
  for (const key of keys) {
    if (typeof stored[key] !== "string") {
      throw new Error("The sync backup is incomplete - it may still be syncing. Try again shortly.");
    }
    ciphertext += stored[key];
  }
  if (ciphertext.length !== descriptor.bytes) {
    throw new Error("The sync backup looks truncated. Try again once Chrome has finished syncing.");
  }

  return {
    kdf: descriptor.kdf,
    blob: { iv: descriptor.iv, ct: ciphertext },
    count: descriptor.count,
    updated: descriptor.updated,
  };
}

export async function clearSyncBackup() {
  await chrome.storage.sync.remove([META_KEY, ...allChunkKeys()]);
}
