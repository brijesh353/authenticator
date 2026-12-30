// Automatic backup into chrome.storage.sync.
//
// Two modes, decided by whether a passphrase is set:
//
//   enc: true  - the AES-256-GCM ciphertext already held locally travels, with
//                the PBKDF2 parameters needed to re-derive the key. Chrome and
//                Google hold an opaque blob; restoring asks for the passphrase.
//   enc: false - no passphrase is set, so there is no ciphertext to mirror and
//                the account list travels as JSON. Restoring needs nothing,
//                and anyone with the Google account can read the secrets.
//
// Sync caps a single item at 8 KB, so the payload is split across numbered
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
    const descriptor = stored[META_KEY];
    if (!descriptor) return null;
    // v1 predates the plaintext mode and was always encrypted.
    return { enc: true, ...descriptor };
  } catch {
    return null; // sync unavailable (policy, offline profile); not an error here
  }
}

/**
 * @param {{payload: string, enc: boolean, count: number, kdf?: object, iv?: string}} backup
 */
export async function writeSyncBackup({ payload, enc, count, kdf = null, iv = null }) {
  if (payload.length > SYNC_CAPACITY_CHARS) {
    throw new Error(
      "Too many accounts to fit in Chrome Sync. Use Download encrypted backup instead."
    );
  }

  const chunks = [];
  for (let at = 0; at < payload.length; at += CHUNK_CHARS) {
    chunks.push(payload.slice(at, at + CHUNK_CHARS));
  }

  const descriptor = {
    v: 2,
    enc,
    kdf,
    iv,
    chunks: chunks.length,
    bytes: payload.length,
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

/** Reassembles the stored payload. Decrypting it (enc: true) needs the passphrase. */
export async function readSyncBackup() {
  const descriptor = await readSyncStatus();
  if (!descriptor) throw new Error("Chrome Sync holds no backup for this extension.");

  const keys = Array.from({ length: descriptor.chunks }, (_, i) => chunkKey(i));
  const stored = await chrome.storage.sync.get(keys);

  let payload = "";
  for (const key of keys) {
    if (typeof stored[key] !== "string") {
      throw new Error("The sync backup is incomplete - it may still be syncing. Try again shortly.");
    }
    payload += stored[key];
  }
  if (payload.length !== descriptor.bytes) {
    throw new Error("The sync backup looks truncated. Try again once Chrome has finished syncing.");
  }

  return {
    enc: descriptor.enc,
    kdf: descriptor.kdf,
    blob: { iv: descriptor.iv, ct: payload },
    payload,
    count: descriptor.count,
    updated: descriptor.updated,
  };
}

export async function clearSyncBackup() {
  await chrome.storage.sync.remove([META_KEY, ...allChunkKeys()]);
}
