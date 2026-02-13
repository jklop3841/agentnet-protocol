import { createHash } from "node:crypto";
import * as canonicalizeLib from "canonicalize";
import nacl from "tweetnacl";

export type JSONObject = Record<string, unknown>;

export interface IntentObject {
  protocol_version: string;
  intent_id: string;
  issuer: string;
  timestamp: string;
  payload: JSONObject;
  security: {
    anchor_hash?: string;
    canon_hash?: string;
    signature?: string;
    [key: string]: unknown;
  };
  extensions?: JSONObject;
  [key: string]: unknown;
}

export interface AnchorObject {
  anchor_version: string;
  protocol: string;
  protocol_version: string;
  hash_alg: string;
  signature_alg: string;
  canonicalization: string;
  core_fields: string[];
  extension_container: string;
  [key: string]: unknown;
}

export interface ValidationResult {
  ok: boolean;
  canon_hash?: string;
  errors: string[];
}

const REQUIRED_CORE_FIELDS = [
  "protocol_version",
  "intent_id",
  "issuer",
  "timestamp",
  "payload",
  "security"
];

function sha256Hex(input: Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[a-f0-9]{64}$/i.test(hex)) {
    throw new Error("Expected 64-char hex string");
  }
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid base64url signature encoding");
  }
  const padLength = (4 - (value.length % 4)) % 4;
  const padded = value + "=".repeat(padLength);
  const base64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  return new Uint8Array(Buffer.from(base64, "base64"));
}

function toJcsBytes(value: unknown): Uint8Array {
  const canonicalizeFn = canonicalizeLib as unknown as
    | ((v: unknown) => string | undefined)
    | { default?: (v: unknown) => string | undefined };
  const fn =
    typeof canonicalizeFn === "function"
      ? canonicalizeFn
      : canonicalizeFn.default;
  if (!fn) {
    throw new Error("canonicalize function is not available");
  }
  const canonical = fn(value);
  if (canonical === undefined) {
    throw new Error("Value cannot be canonicalized by RFC8785 JCS");
  }
  return new TextEncoder().encode(canonical);
}

export function intentWithoutSignature(intent: IntentObject): IntentObject {
  const clone = structuredClone(intent);
  if (clone.security && typeof clone.security === "object") {
    delete clone.security.signature;
    delete clone.security.canon_hash;
  }
  return clone;
}

export function canonicalBytesForIntent(intent: IntentObject): Uint8Array {
  return toJcsBytes(intentWithoutSignature(intent));
}

export function computeCanonHash(intent: IntentObject): string {
  return sha256Hex(canonicalBytesForIntent(intent));
}

export function computeAnchorHash(anchor: AnchorObject): string {
  return sha256Hex(toJcsBytes(anchor));
}

export function publicKeyFromSeedHex(seedHex: string): string {
  const seed = hexToBytes(seedHex);
  const pair = nacl.sign.keyPair.fromSeed(seed);
  return Buffer.from(pair.publicKey).toString("hex");
}

export function signCanonHash(canonHashHex: string, seedHex: string): string {
  const hashBytes = hexToBytes(canonHashHex);
  const seed = hexToBytes(seedHex);
  const pair = nacl.sign.keyPair.fromSeed(seed);
  const sig = nacl.sign.detached(hashBytes, pair.secretKey);
  return bytesToBase64Url(sig);
}

export function verifyCanonHashSignature(
  canonHashHex: string,
  signatureBase64Url: string,
  publicKeyHex: string
): boolean {
  let signature: Uint8Array;
  try {
    signature = base64UrlToBytes(signatureBase64Url);
  } catch {
    return false;
  }
  if (signature.length !== 64) {
    return false;
  }
  const hashBytes = hexToBytes(canonHashHex);
  const publicKey = hexToBytes(publicKeyHex);
  return nacl.sign.detached.verify(hashBytes, signature, publicKey);
}

export function validateIntentCore(
  intent: IntentObject,
  anchor: AnchorObject
): ValidationResult {
  const errors: string[] = [];

  for (const field of REQUIRED_CORE_FIELDS) {
    if (!(field in intent)) {
      errors.push(`Missing required core field: ${field}`);
    }
  }

  const topLevelKeys = Object.keys(intent);
  for (const key of topLevelKeys) {
    const inCore = anchor.core_fields.includes(key);
    if (!inCore) {
      errors.push(`Unknown top-level field outside extensions rule: ${key}`);
    }
  }

  if (!intent.security?.anchor_hash) {
    errors.push("Missing security.anchor_hash");
  } else {
    const expectedAnchorHash = computeAnchorHash(anchor);
    if (intent.security.anchor_hash !== expectedAnchorHash) {
      errors.push("security.anchor_hash does not match core anchor hash");
    }
  }
  const notes = intent.payload?.notes;
  if (!Array.isArray(notes)) {
    errors.push("payload.notes must be an array");
  }

  let canonHash: string | undefined;
  try {
    canonHash = computeCanonHash(intent);
  } catch (err) {
    errors.push(
      `Canonicalization failed: ${err instanceof Error ? err.message : "unknown error"}`
    );
  }

  return {
    ok: errors.length === 0,
    canon_hash: canonHash,
    errors
  };
}
