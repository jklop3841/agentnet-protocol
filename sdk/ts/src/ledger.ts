import { appendFileSync, readFileSync } from "node:fs";
import { EOL } from "node:os";
import type { IntentObject } from "./validator.js";
import {
  computeCanonHash,
  verifyCanonHashSignature
} from "./validator.js";
import type { ExecutionReceipt } from "./receipt.js";
import { verifyReceiptSignature } from "./receipt.js";

export interface LedgerVerifyResult {
  ok: boolean;
  errors: string[];
}

export function appendLedgerReceipt(
  ledgerPath: string,
  receipt: ExecutionReceipt
): void {
  appendFileSync(ledgerPath, `${JSON.stringify(receipt)}${EOL}`, "utf8");
}

export function loadLedgerReceipts(ledgerPath: string): ExecutionReceipt[] {
  const raw = readFileSync(ledgerPath, "utf8");
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return lines.map((line, idx) => {
    try {
      return JSON.parse(line) as ExecutionReceipt;
    } catch {
      throw new Error(`Invalid JSON on ledger line ${idx + 1}`);
    }
  });
}

export function verifyLedger(
  receipts: ExecutionReceipt[],
  intentsById: Record<string, IntentObject>,
  publicKeysByDid: Record<string, string>
): LedgerVerifyResult {
  const errors: string[] = [];
  const seenReceiptIds = new Set<string>();

  for (let i = 0; i < receipts.length; i += 1) {
    const line = i + 1;
    const receipt = receipts[i];
    if (!receipt.receipt_id) {
      errors.push(`line ${line}: missing receipt_id`);
      continue;
    }
    if (seenReceiptIds.has(receipt.receipt_id)) {
      errors.push(`line ${line}: duplicate receipt_id ${receipt.receipt_id}`);
      continue;
    }
    seenReceiptIds.add(receipt.receipt_id);

    if (!receipt.receipt_sig) {
      errors.push(`line ${line}: missing receipt_sig`);
      continue;
    }
    const receiptPub = publicKeysByDid[receipt.issuer];
    if (!receiptPub) {
      errors.push(`line ${line}: missing public key for receipt issuer`);
      continue;
    }
    if (!verifyReceiptSignature(receipt, receiptPub)) {
      errors.push(`line ${line}: invalid receipt signature`);
      continue;
    }

    const intent = intentsById[receipt.intent_id];
    if (!intent) {
      errors.push(`line ${line}: missing referenced intent ${receipt.intent_id}`);
      continue;
    }
    const recomputedIntentHash = computeCanonHash(intent);
    if (recomputedIntentHash !== receipt.canon_hash) {
      errors.push(`line ${line}: intent canon_hash mismatch`);
      continue;
    }
    if (!intent.security?.signature) {
      errors.push(`line ${line}: missing intent signature`);
      continue;
    }
    const intentPub = publicKeysByDid[intent.issuer];
    if (!intentPub) {
      errors.push(`line ${line}: missing public key for intent issuer`);
      continue;
    }
    const intentSigOk = verifyCanonHashSignature(
      recomputedIntentHash,
      intent.security.signature,
      intentPub
    );
    if (!intentSigOk) {
      errors.push(`line ${line}: invalid intent signature`);
      continue;
    }
  }

  return { ok: errors.length === 0, errors };
}
