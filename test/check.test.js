"use strict";

const { test } = require("node:test");
const assert = require("node:assert");
const {
  parseArgs,
  secretWarning,
  base58CheckEncode,
  bech32Encode,
  keccak256,
  checkAddress,
  compareAddresses,
  XRP_ALPHABET,
} = require("../bin/clipboard-guard.js");

const BTC_BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
// Hijack lookalike: same first 6 (bc1qw5), same last 6 (v8f3t4),
// different middle — the exact trick clipboard malware uses.
const HIJACKED = "bc1qw5" + "x".repeat(30) + "v8f3t4";

test("parseArgs reads positionals and flags", () => {
  const p = parseArgs(["aaa", "bbb"]);
  assert.strictEqual(p.copied, "aaa");
  assert.strictEqual(p.pasted, "bbb");
  const f = parseArgs(["--from", "aaa", "--to", "bbb", "--json"]);
  assert.strictEqual(f.copied, "aaa");
  assert.strictEqual(f.pasted, "bbb");
  assert.strictEqual(f.json, true);
  const one = parseArgs(["aaa"]);
  assert.strictEqual(one.copied, "aaa");
  assert.strictEqual(one.pasted, null);
});

test("exact match passes, case-only bech32/ETH difference still matches", () => {
  assert.strictEqual(compareAddresses(BTC_BECH32, BTC_BECH32).match, true);
  const upper = compareAddresses(BTC_BECH32, BTC_BECH32.toUpperCase());
  assert.strictEqual(upper.match, true);
  assert.strictEqual(upper.caseOnly, true);
  const eth = compareAddresses(
    "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
    "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
  );
  assert.strictEqual(eth.match, true);
  // Base58 is case-sensitive: a case flip is a different address.
  const b58 = compareAddresses(
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    "1a1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
  );
  assert.strictEqual(b58.match, false);
});

test("hijack mismatch: same first6/last6, different middle is caught", () => {
  assert.strictEqual(HIJACKED.length, BTC_BECH32.length);
  assert.strictEqual(HIJACKED.slice(0, 6), BTC_BECH32.slice(0, 6));
  assert.strictEqual(HIJACKED.slice(-6), BTC_BECH32.slice(-6));
  const r = compareAddresses(BTC_BECH32, HIJACKED);
  assert.strictEqual(r.match, false);
  assert.strictEqual(r.sameEnds, true);
  assert.ok(r.diffCount > 10);
  assert.strictEqual(r.firstDiff, 6);
});

test("keccak256 matches the known empty-string hash", () => {
  assert.strictEqual(
    keccak256("").toString("hex"),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  );
});

test("BTC legacy, segwit, taproot checksums validate; tampered fails", () => {
  assert.strictEqual(checkAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").valid, true);
  assert.strictEqual(checkAddress(BTC_BECH32).coin, "BTC");
  assert.strictEqual(checkAddress(BTC_BECH32).valid, true);
  const taproot = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
  assert.strictEqual(checkAddress(taproot).valid, true);
  // One character changed in each family -> checksum must fail.
  assert.strictEqual(checkAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").valid, false);
  assert.strictEqual(checkAddress(BTC_BECH32.replace("508d", "508e")).valid, false);
  assert.strictEqual(checkAddress(HIJACKED).valid, false);
});

test("ETH EIP-55 checksum valid, tampered case invalid, all-lower ok", () => {
  const good = checkAddress("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe");
  assert.strictEqual(good.coin, "ETH/EVM");
  assert.strictEqual(good.valid, true);
  assert.match(good.detail, /EIP-55 checksum valid/);
  const tampered = checkAddress("0xDe0B295669a9FD93d5F28D9Ec85E40f4cb697BAe");
  assert.strictEqual(tampered.valid, false);
  const lower = checkAddress("0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae");
  assert.strictEqual(lower.valid, true);
  assert.match(lower.detail, /no EIP-55 checksum/);
  assert.strictEqual(checkAddress("0x1234").valid, false);
});

test("SOL, XRP, DOGE formats validate", () => {
  assert.strictEqual(checkAddress("11111111111111111111111111111111").coin, "SOL");
  assert.strictEqual(checkAddress("11111111111111111111111111111111").valid, true);
  assert.strictEqual(checkAddress("rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh").coin, "XRP");
  assert.strictEqual(checkAddress("rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh").valid, true);
  assert.strictEqual(checkAddress("DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L").coin, "DOGE");
  assert.strictEqual(checkAddress("DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L").valid, true);
});

test("LTC legacy + bech32 round-trip through encoders", () => {
  const payload = Buffer.alloc(20, 7);
  const ltc = base58CheckEncode(0x30, payload);
  assert.strictEqual(checkAddress(ltc).coin, "LTC");
  assert.strictEqual(checkAddress(ltc).valid, true);
  // ltc1 segwit: witness v0 + 20-byte program, 5-bit groups.
  const program = [];
  let acc = 0, bits = 0;
  for (const byte of payload) {
    acc = (acc << 8) | byte;
    bits += 8;
    while (bits >= 5) { bits -= 5; program.push((acc >> bits) & 31); }
  }
  if (bits > 0) program.push((acc << (5 - bits)) & 31);
  const ltc1 = bech32Encode("ltc", [0].concat(program), "bech32");
  assert.strictEqual(checkAddress(ltc1).coin, "LTC");
  assert.strictEqual(checkAddress(ltc1).valid, true);
  // XRP round-trip with ripple alphabet.
  const xrp = base58CheckEncode(0x00, payload, XRP_ALPHABET);
  assert.strictEqual(checkAddress(xrp).coin, "XRP");
  assert.strictEqual(checkAddress(xrp).valid, true);
});

test("seed phrase and private key tripwire fires, addresses don't", () => {
  const seed12 =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
  assert.match(secretWarning(seed12), /seed phrase/);
  const seed24 = (seed12 + " " + seed12).trim();
  assert.match(secretWarning(seed24), /24-word seed phrase/);
  assert.match(secretWarning("a".repeat(64)), /private key/);
  assert.match(secretWarning("0x" + "ab".repeat(32)), /private key/);
  assert.strictEqual(secretWarning(BTC_BECH32), null);
  assert.strictEqual(secretWarning("0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"), null);
  // Warning must never echo the secret back.
  assert.ok(!secretWarning(seed12).includes("sausage"));
});

test("garbage input is invalid, not a crash", () => {
  assert.strictEqual(checkAddress("").valid, false);
  assert.strictEqual(checkAddress("hello world").valid, false);
  assert.strictEqual(checkAddress("bc1qnotreal").valid, false);
});
