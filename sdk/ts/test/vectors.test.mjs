import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeCanonHash,
  publicKeyFromSeedHex,
  signCanonHash,
  verifyCanonHashSignature
} from "../dist/validator.js";
import {
  computeReceiptHash,
  verifyReceiptSignature
} from "../dist/receipt.js";
import { verifyLedger } from "../dist/ledger.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../../..");
const canonVectors = JSON.parse(
  fs.readFileSync(path.join(root, "tests/vectors/canon_cases.json"), "utf8")
);
const signatureVectors = JSON.parse(
  fs.readFileSync(path.join(root, "tests/vectors/signature_cases.json"), "utf8")
);
const receiptVectors = JSON.parse(
  fs.readFileSync(path.join(root, "tests/vectors/receipt_cases.json"), "utf8")
);

test("canon vectors match expected hash", () => {
  for (const item of canonVectors.cases) {
    const hash = computeCanonHash(item.intent);
    assert.equal(hash, item.expected_canon_hash, item.id);
  }
});

test("signature vectors sign and verify behavior", () => {
  for (const item of signatureVectors.cases) {
    if (item.kind === "positive") {
      const computed = computeCanonHash(item.intent);
      assert.equal(computed, item.expected_canon_hash, item.id);
      const signature = signCanonHash(computed, item.seed_hex);
      assert.equal(signature, item.expected_signature_base64url, item.id);
      const pub = publicKeyFromSeedHex(item.seed_hex);
      assert.equal(pub, item.public_key_hex, item.id);
      assert.equal(
        verifyCanonHashSignature(computed, signature, item.public_key_hex),
        true,
        item.id
      );
    } else {
      const tamperedHash = computeCanonHash(item.tampered_intent);
      assert.equal(
        verifyCanonHashSignature(
          tamperedHash,
          item.expected_signature_base64url,
          item.public_key_hex
        ),
        false,
        item.id
      );
    }
  }
});

test("signature verify rejects wrong byte length", () => {
  const pub = publicKeyFromSeedHex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  );
  const digest = "aa".repeat(32);
  assert.equal(verifyCanonHashSignature(digest, "AQ", pub), false);
});

test("receipt vectors hash and signature behavior", () => {
  for (const item of receiptVectors.cases) {
    assert.equal(computeReceiptHash(item.receipt), item.expected_receipt_hash, item.id);
    assert.equal(verifyReceiptSignature(item.receipt, item.public_key_hex), true, item.id);

    const replay = item.replay_receipt;
    const a = { ...item.receipt };
    const b = { ...replay };
    delete a.receipt_sig;
    delete b.receipt_sig;
    assert.equal(a.intent_id, b.intent_id, item.id);
    assert.equal(a.canon_hash, b.canon_hash, item.id);
    assert.equal(a.issuer, b.issuer, item.id);
    assert.equal(a.tool_calls, b.tool_calls, item.id);
    assert.equal(a.tokens, b.tokens, item.id);
    assert.equal(a.artifacts_digest, b.artifacts_digest, item.id);
    assert.equal(a.timestamp, b.timestamp, item.id);
  }
});

test("verify ledger detects tampering and duplicate ids", () => {
  const seed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
  const intentPub = publicKeyFromSeedHex(seed);
  const receipt = receiptVectors.cases[0].receipt;
  const intent = structuredClone(receiptVectors.cases[0].intent);
  const canon = computeCanonHash(intent);
  intent.security.signature = signCanonHash(canon, seed);
  const clean = verifyLedger(
    [receipt],
    { [receipt.intent_id]: intent },
    {
      "did:key:z6Mktestissuer": intentPub,
      [receipt.issuer]: receiptVectors.cases[0].public_key_hex
    }
  );
  assert.equal(clean.ok, true);

  const tampered = structuredClone(receipt);
  tampered.tokens += 1;
  const tamperedRes = verifyLedger(
    [tampered],
    { [tampered.intent_id]: intent },
    {
      "did:key:z6Mktestissuer": intentPub,
      [tampered.issuer]: receiptVectors.cases[0].public_key_hex
    }
  );
  assert.equal(tamperedRes.ok, false);

  const dupRes = verifyLedger(
    [receipt, receipt],
    {
      [receipt.intent_id]: intent
    },
    {
      "did:key:z6Mktestissuer": intentPub,
      [receipt.issuer]: receiptVectors.cases[0].public_key_hex
    }
  );
  assert.equal(dupRes.ok, false);
});
