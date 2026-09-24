// Decoder for otpauth-migration:// URIs - the QR codes Google Authenticator
// produces under "Transfer accounts > Export accounts". The payload is a
// base64'd protobuf, so this is a hand-rolled minimal protobuf reader.
import { base32Encode } from "./base32.js";
import { normalizeAccount } from "./otpauth.js";

const ALGORITHM = { 0: "SHA1", 1: "SHA1", 2: "SHA256", 3: "SHA512", 4: "SHA1" };
const DIGITS = { 0: 6, 1: 6, 2: 8 };
const TYPE = { 0: "totp", 1: "hotp", 2: "totp" };

class Reader {
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }
  get done() {
    return this.pos >= this.bytes.length;
  }
  varint() {
    let result = 0;
    let shift = 1;
    for (let i = 0; i < 10; i++) {
      if (this.done) throw new Error("Truncated payload.");
      const byte = this.bytes[this.pos++];
      result += (byte & 0x7f) * shift;
      if ((byte & 0x80) === 0) return result;
      shift *= 128;
    }
    throw new Error("Malformed varint.");
  }
  bytesField() {
    const len = this.varint();
    if (this.pos + len > this.bytes.length) throw new Error("Truncated payload.");
    const slice = this.bytes.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }
  skip(wireType) {
    if (wireType === 0) this.varint();
    else if (wireType === 2) this.bytesField();
    else if (wireType === 5) this.pos += 4;
    else if (wireType === 1) this.pos += 8;
    else throw new Error(`Unsupported wire type ${wireType}.`);
  }
}

function decodeBase64(value) {
  const normalized = decodeURIComponent(value).replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function readOtpParameters(bytes) {
  const reader = new Reader(bytes);
  const decoder = new TextDecoder();
  const params = { algorithm: "SHA1", digits: 6, type: "totp", counter: 0, issuer: "", name: "" };
  while (!reader.done) {
    const tag = reader.varint();
    const field = tag >>> 3;
    const wire = tag & 7;
    switch (field) {
      case 1:
        params.secret = base32Encode(reader.bytesField());
        break;
      case 2:
        params.name = decoder.decode(reader.bytesField());
        break;
      case 3:
        params.issuer = decoder.decode(reader.bytesField());
        break;
      case 4:
        params.algorithm = ALGORITHM[reader.varint()] || "SHA1";
        break;
      case 5:
        params.digits = DIGITS[reader.varint()] || 6;
        break;
      case 6:
        params.type = TYPE[reader.varint()] || "totp";
        break;
      case 7:
        params.counter = reader.varint();
        break;
      default:
        reader.skip(wire);
    }
  }
  if (!params.secret) throw new Error("Migration entry has no secret.");
  // Google puts "Issuer:name" in the name field when the issuer is also set.
  if (params.issuer && params.name.startsWith(params.issuer + ":")) {
    params.name = params.name.slice(params.issuer.length + 1).trim();
  }
  return normalizeAccount(params);
}

export function isMigrationUri(text) {
  return /^otpauth-migration:\/\//i.test(String(text).trim());
}

// Returns { accounts, batchIndex, batchSize, batchId } so the UI can tell the
// user when a multi-QR export is only partly imported. batchId identifies the
// export run, so parts of two different exports are not mixed up.
export function parseMigration(uri) {
  const url = new URL(String(uri).trim());
  const data = url.searchParams.get("data");
  if (!data) throw new Error("Migration link has no data.");
  const reader = new Reader(decodeBase64(data));
  const accounts = [];
  let batchSize = 1;
  let batchIndex = 0;
  let batchId = 0;
  while (!reader.done) {
    const tag = reader.varint();
    const field = tag >>> 3;
    const wire = tag & 7;
    if (field === 1 && wire === 2) accounts.push(readOtpParameters(reader.bytesField()));
    else if (field === 3 && wire === 0) batchSize = reader.varint();
    else if (field === 4 && wire === 0) batchIndex = reader.varint();
    else if (field === 5 && wire === 0) batchId = reader.varint();
    else reader.skip(wire);
  }
  if (!accounts.length) throw new Error("No accounts found in the migration link.");
  return { accounts, batchSize, batchIndex, batchId };
}
