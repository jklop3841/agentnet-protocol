#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { canonicalBytesForIntent, computeCanonHash, validateIntentCore, signCanonHash, verifyCanonHashSignature } from "../../sdk/ts/dist/validator.js";
import { signReceipt } from "../../sdk/ts/dist/receipt.js";
import { appendLedgerReceipt, loadLedgerReceipts, verifyLedger } from "../../sdk/ts/dist/ledger.js";

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJson(file, data) {
  fs.writeFileSync(file, `${JSON.stringify(data, null, 2)}\n`, "utf8");
}

function readText(file) {
  return fs.readFileSync(file, "utf8").trim();
}

function argValue(args, key, fallback = "") {
  const idx = args.indexOf(key);
  if (idx === -1 || idx + 1 >= args.length) {
    return fallback;
  }
  return args[idx + 1];
}

function hasFlag(args, key) {
  return args.includes(key);
}

function usage() {
  console.log(`agentnet commands:
  agentnet canon <intent.json>
  agentnet sign <intent.json> --key <seed.hex> [--out <intent.signed.json>]
  agentnet verify <intent.json> --pub <pub.hex> [--anchor <core_anchor_v1.json>]
  agentnet receipt <intent.json> --executor <seed.hex> --issuer <did:key:...> [--out <receipt.json>] [--tool-calls N] [--tokens N] [--wall-ms N] [--artifacts-digest HEX]
  agentnet ledger append <receipt.json> --ledger <ledger.jsonl>
  agentnet ledger verify <ledger.jsonl> --intents <intents_by_id.json> --pubkeys <pubkeys_by_did.json>`);
}

function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

try {
  const args = process.argv.slice(2);
  if (args.length === 0 || hasFlag(args, "--help") || hasFlag(args, "-h")) {
    usage();
    process.exit(0);
  }

  const cmd = args[0];
  if (cmd === "canon") {
    const intentPath = args[1];
    const intent = readJson(intentPath);
    process.stdout.write(`${new TextDecoder().decode(canonicalBytesForIntent(intent))}\n`);
    process.exit(0);
  }

  if (cmd === "sign") {
    const intentPath = args[1];
    const out = argValue(args, "--out");
    const keyPath = argValue(args, "--key");
    if (!keyPath) {
      throw new Error("Missing --key <seed.hex>");
    }
    const intent = readJson(intentPath);
    const canonHash = computeCanonHash(intent);
    const signature = signCanonHash(canonHash, readText(keyPath));
    intent.security = intent.security || {};
    intent.security.canon_hash = canonHash;
    intent.security.signature = signature;
    if (out) {
      writeJson(out, intent);
    } else {
      process.stdout.write(`${JSON.stringify(intent, null, 2)}\n`);
    }
    process.exit(0);
  }

  if (cmd === "verify") {
    const intentPath = args[1];
    const pubPath = argValue(args, "--pub");
    const anchorPath = argValue(args, "--anchor", path.resolve(process.cwd(), "anchor/core_anchor_v1.json"));
    if (!pubPath) {
      throw new Error("Missing --pub <pub.hex>");
    }
    const intent = readJson(intentPath);
    const anchor = readJson(anchorPath);
    const core = validateIntentCore(intent, anchor);
    if (!core.ok) {
      throw new Error(`Intent core invalid: ${core.errors.join("; ")}`);
    }
    if (!intent.security?.signature) {
      throw new Error("Missing intent security.signature");
    }
    const ok = verifyCanonHashSignature(core.canon_hash, intent.security.signature, readText(pubPath));
    if (!ok) {
      throw new Error("Intent signature verify failed");
    }
    console.log("Intent verification: OK");
    process.exit(0);
  }

  if (cmd === "receipt") {
    const intentPath = args[1];
    const execPath = argValue(args, "--executor");
    const issuer = argValue(args, "--issuer");
    const out = argValue(args, "--out");
    if (!execPath || !issuer) {
      throw new Error("Missing --executor <seed.hex> or --issuer <did:key:...>");
    }
    const intent = readJson(intentPath);
    const receipt = {
      receipt_id: `receipt-${Date.now()}`,
      intent_id: intent.intent_id,
      canon_hash: computeCanonHash(intent),
      issuer,
      tool_calls: Number(argValue(args, "--tool-calls", "0")),
      tokens: Number(argValue(args, "--tokens", "0")),
      wall_ms: Number(argValue(args, "--wall-ms", "0")),
      artifacts_digest: argValue(args, "--artifacts-digest", "0".repeat(64)),
      timestamp: nowIso()
    };
    const signed = signReceipt(receipt, readText(execPath));
    if (out) {
      writeJson(out, signed);
    } else {
      process.stdout.write(`${JSON.stringify(signed, null, 2)}\n`);
    }
    process.exit(0);
  }

  if (cmd === "ledger" && args[1] === "append") {
    const receiptPath = args[2];
    const ledgerPath = argValue(args, "--ledger");
    if (!ledgerPath) {
      throw new Error("Missing --ledger <ledger.jsonl>");
    }
    const receipt = readJson(receiptPath);
    appendLedgerReceipt(ledgerPath, receipt);
    console.log(`Ledger append: OK (${ledgerPath})`);
    process.exit(0);
  }

  if (cmd === "ledger" && args[1] === "verify") {
    const ledgerPath = args[2];
    const intentsPath = argValue(args, "--intents");
    const pubkeysPath = argValue(args, "--pubkeys");
    if (!intentsPath || !pubkeysPath) {
      throw new Error("Missing --intents <intents_by_id.json> or --pubkeys <pubkeys_by_did.json>");
    }
    const receipts = loadLedgerReceipts(ledgerPath);
    const intentsById = readJson(intentsPath);
    const pubkeysByDid = readJson(pubkeysPath);
    const result = verifyLedger(receipts, intentsById, pubkeysByDid);
    if (!result.ok) {
      console.log("Ledger verification: FAILED");
      for (const error of result.errors) {
        console.log(error);
      }
      process.exit(2);
    }
    const intentCount = new Set(receipts.map((r) => r.intent_id)).size;
    console.log("Ledger verification: OK");
    console.log(`Receipts: ${receipts.length}`);
    console.log(`Intents verified: ${intentCount}`);
    console.log("No tampering detected.");
    process.exit(0);
  }

  usage();
  process.exit(1);
} catch (err) {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
