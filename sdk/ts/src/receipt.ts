import { createHash } from "node:crypto";
import * as canonicalizeLib from "canonicalize";
import nacl from "tweetnacl";

export interface ExecutionReceipt {
  receipt_id: string;
  intent_id: string;
  canon_hash: string;
  issuer: string;
  tool_calls: number;
  tokens: number;
  wall_ms: number;
  artifacts_digest: string;
  timestamp: string;
  receipt_sig?: string;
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

export function receiptWithoutSignature(
  receipt: ExecutionReceipt
): ExecutionReceipt {
  const clone = structuredClone(receipt);
  delete clone.receipt_sig;
  return clone;
}

export function computeReceiptHash(receipt: ExecutionReceipt): string {
  const bytes = toJcsBytes(receiptWithoutSignature(receipt));
  return createHash("sha256").update(bytes).digest("hex");
}

export function signReceipt(
  receipt: ExecutionReceipt,
  seedHex: string
): ExecutionReceipt {
  const digest = hexToBytes(computeReceiptHash(receipt));
  const seed = hexToBytes(seedHex);
  const pair = nacl.sign.keyPair.fromSeed(seed);
  const sig = nacl.sign.detached(digest, pair.secretKey);
  return { ...receipt, receipt_sig: bytesToBase64Url(sig) };
}

export function verifyReceiptSignature(
  receipt: ExecutionReceipt,
  publicKeyHex: string
): boolean {
  if (!receipt.receipt_sig) {
    return false;
  }
  let sig: Uint8Array;
  try {
    sig = base64UrlToBytes(receipt.receipt_sig);
  } catch {
    return false;
  }
  if (sig.length !== 64) {
    return false;
  }
  const digest = hexToBytes(computeReceiptHash(receipt));
  const pub = hexToBytes(publicKeyHex);
  return nacl.sign.detached.verify(digest, sig, pub);
}
