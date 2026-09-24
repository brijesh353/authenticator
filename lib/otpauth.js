// Parse / build otpauth:// URIs (the format inside every 2FA QR code).
import { base32Decode, base32Encode } from "./base32.js";

export function newId() {
  return crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2);
}

export function normalizeAccount(raw) {
  const type = raw.type === "hotp" ? "hotp" : "totp";
  const algorithm = (raw.algorithm || "SHA1").toUpperCase().replace("-", "");
  const digits = [6, 7, 8].includes(Number(raw.digits)) ? Number(raw.digits) : 6;
  const secret = String(raw.secret || "").toUpperCase().replace(/[\s-]/g, "").replace(/=+$/, "");
  base32Decode(secret); // throws on a bad secret before we ever store it
  return {
    id: raw.id || newId(),
    type,
    issuer: (raw.issuer || "").trim(),
    name: (raw.name || "").trim(),
    secret,
    algorithm: ["SHA1", "SHA256", "SHA512"].includes(algorithm) ? algorithm : "SHA1",
    digits,
    period: type === "totp" ? Number(raw.period) || 30 : 30,
    counter: type === "hotp" ? Number(raw.counter) || 0 : 0,
    added: raw.added || Date.now(),
  };
}

export function parseOtpauth(uri) {
  const text = String(uri).trim();
  if (!/^otpauth:\/\//i.test(text)) throw new Error("Not an otpauth:// URI.");
  const url = new URL(text);
  const type = url.host.toLowerCase();
  if (type !== "totp" && type !== "hotp") throw new Error(`Unsupported OTP type "${type}".`);

  let label = decodeURIComponent(url.pathname.replace(/^\//, ""));
  let issuer = url.searchParams.get("issuer") || "";
  let name = label;
  const sep = label.indexOf(":");
  if (sep !== -1) {
    const prefix = label.slice(0, sep).trim();
    name = label.slice(sep + 1).trim();
    if (!issuer) issuer = prefix;
  }

  const secret = url.searchParams.get("secret");
  if (!secret) throw new Error("QR code has no secret.");

  return normalizeAccount({
    type,
    issuer,
    name,
    secret,
    algorithm: url.searchParams.get("algorithm") || "SHA1",
    digits: url.searchParams.get("digits") || 6,
    period: url.searchParams.get("period") || 30,
    counter: url.searchParams.get("counter") || 0,
  });
}

export function buildOtpauth(account) {
  const label = account.issuer ? `${account.issuer}:${account.name}` : account.name || "account";
  const params = new URLSearchParams();
  params.set("secret", account.secret);
  if (account.issuer) params.set("issuer", account.issuer);
  if (account.algorithm && account.algorithm !== "SHA1") params.set("algorithm", account.algorithm);
  if (account.digits && account.digits !== 6) params.set("digits", String(account.digits));
  if (account.type === "hotp") params.set("counter", String(account.counter || 0));
  else if (account.period && account.period !== 30) params.set("period", String(account.period));
  return `otpauth://${account.type}/${encodeURIComponent(label)}?${params.toString()}`;
}

export function displayName(account) {
  if (account.issuer && account.name) return `${account.issuer} (${account.name})`;
  return account.issuer || account.name || "Unnamed account";
}

// Two entries are "the same account" when the secret and label match.
export function accountKey(account) {
  return [account.type, account.secret, account.issuer.toLowerCase(), account.name.toLowerCase()].join("|");
}

export { base32Encode };
