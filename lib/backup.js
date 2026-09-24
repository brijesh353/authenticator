// Passphrase-encrypted backup files: AES-256-GCM with a PBKDF2-SHA256 key,
// the same construction the vault uses at rest. The envelope is plain JSON so
// the file stays inspectable and restorable by any tool that knows the format,
// while the account list inside is ciphertext.
import { deriveKey, PBKDF2_ITERATIONS } from "./vault.js";
import { normalizeAccount } from "./otpauth.js";

export const BACKUP_FORMAT = "snap-authenticator-encrypted-backup";
export const MIN_PASSPHRASE_LENGTH = 8;

const toB64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export function isEncryptedBackup(value) {
  return Boolean(value) && typeof value === "object" && value.format === BACKUP_FORMAT;
}

export async function encryptBackup(accounts, passphrase) {
  if (!passphrase || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Use a backup passphrase of at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }
  if (!accounts.length) throw new Error("No accounts to export.");

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const plaintext = new TextEncoder().encode(JSON.stringify(accounts));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);

  return {
    app: "snap-authenticator",
    format: BACKUP_FORMAT,
    version: 1,
    exported: new Date().toISOString(),
    count: accounts.length, // handy when restoring; reveals nothing secret
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations: PBKDF2_ITERATIONS, salt: toB64(salt) },
    cipher: { name: "AES-GCM", iv: toB64(iv) },
    data: toB64(ciphertext),
  };
}

export async function decryptBackup(envelope, passphrase) {
  if (!isEncryptedBackup(envelope)) throw new Error("Not an encrypted backup file.");
  if (!passphrase) throw new Error("This backup is encrypted - enter its passphrase above, then import again.");
  if (!envelope.kdf?.salt || !envelope.cipher?.iv || !envelope.data) {
    throw new Error("This backup file is incomplete.");
  }

  const key = await deriveKey(
    passphrase,
    fromB64(envelope.kdf.salt),
    Number(envelope.kdf.iterations) || PBKDF2_ITERATIONS
  );

  let plaintext;
  try {
    plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64(envelope.cipher.iv) },
      key,
      fromB64(envelope.data)
    );
  } catch {
    // AES-GCM authentication failed: wrong passphrase, or the file was altered.
    throw new Error("Wrong passphrase for this backup.");
  }

  const accounts = JSON.parse(new TextDecoder().decode(plaintext));
  if (!Array.isArray(accounts)) throw new Error("This backup does not contain an account list.");
  return accounts.map(normalizeAccount);
}
