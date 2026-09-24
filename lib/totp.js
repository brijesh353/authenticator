// HOTP (RFC 4226) and TOTP (RFC 6238) on top of Web Crypto.
import { base32Decode } from "./base32.js";

const HASH_NAMES = {
  SHA1: "SHA-1",
  SHA256: "SHA-256",
  SHA512: "SHA-512",
};

export const ALGORITHMS = Object.keys(HASH_NAMES);

const keyCache = new Map();

async function hmacKey(secretBytes, algorithm) {
  const cacheKey = algorithm + ":" + secretBytes.join(",");
  let key = keyCache.get(cacheKey);
  if (!key) {
    key = await crypto.subtle.importKey(
      "raw",
      secretBytes,
      { name: "HMAC", hash: { name: HASH_NAMES[algorithm] } },
      false,
      ["sign"]
    );
    keyCache.set(cacheKey, key);
  }
  return key;
}

function counterBytes(counter) {
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter % 0x100000000);
  return buf;
}

export async function hotp(secret, counter, { algorithm = "SHA1", digits = 6 } = {}) {
  const algo = String(algorithm).toUpperCase();
  if (!HASH_NAMES[algo]) throw new Error(`Unsupported algorithm: ${algorithm}`);
  const secretBytes = typeof secret === "string" ? base32Decode(secret) : secret;
  const key = await hmacKey(secretBytes, algo);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes(counter)));
  // Dynamic truncation: low 4 bits of the last byte pick the offset.
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

export function periodInfo(account, now = Date.now()) {
  const period = Number(account.period) || 30;
  const seconds = Math.floor(now / 1000);
  const step = Math.floor(seconds / period);
  const remaining = period - (seconds % period);
  return { period, step, remaining };
}

// Returns { code, step, remaining } - `step` lets callers know when to refresh.
export async function generate(account, now = Date.now()) {
  const digits = Number(account.digits) || 6;
  const algorithm = (account.algorithm || "SHA1").toUpperCase();
  if (account.type === "hotp") {
    const counter = Number(account.counter) || 0;
    return {
      code: await hotp(account.secret, counter, { algorithm, digits }),
      step: counter,
      remaining: null,
    };
  }
  const { step, remaining, period } = periodInfo(account, now);
  return {
    code: await hotp(account.secret, step, { algorithm, digits }),
    step,
    remaining,
    period,
  };
}

export function formatCode(code) {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}
