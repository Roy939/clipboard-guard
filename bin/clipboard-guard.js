#!/usr/bin/env node
"use strict";

/**
 * clipboard-guard
 *
 * The address changed when you pasted it. Clipboard-hijack malware
 * (and fake wallet pages) watch for a copied crypto address and swap
 * in the scammer's address — often with the same first and last few
 * characters, so it looks right at a glance. You hit send, and the
 * money is gone. There is no undo and no recovery.
 *
 * This tool compares the address you COPIED against the address that
 * LANDED in the send box, character by character, and screams if
 * they differ. It also validates a single address's format/checksum.
 *
 * Works fully offline. Sends nothing anywhere. NEVER asks for seed
 * phrases or private keys — and warns loudly if you paste one.
 * It never declares a payment "safe": even on a match, send a small
 * test amount first for large payments.
 *
 * More free scam checks: https://domainlaurel.com
 */

const crypto = require("node:crypto");

// ---------------------------------------------------------------- args

function parseArgs(argv) {
  const o = { copied: null, pasted: null, json: false, help: false };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--from" || a === "--copied") o.copied = argv[++i] || null;
    else if (a === "--to" || a === "--pasted") o.pasted = argv[++i] || null;
    else if (a === "--json") o.json = true;
    else if (a === "--help" || a === "-h") o.help = true;
    else if (a.startsWith("--from=")) o.copied = a.slice(7);
    else if (a.startsWith("--to=")) o.pasted = a.slice(5);
    else positional.push(a);
  }
  // A seed phrase arrives as many positional words — keep them joined
  // so the tripwire below can catch it instead of treating word 1 as
  // an address.
  if (positional.length > 2 && !o.copied && !o.pasted) {
    o.copied = positional.join(" ");
  } else {
    if (!o.copied && positional[0]) o.copied = positional[0];
    if (!o.pasted && positional[1]) o.pasted = positional[1];
  }
  return o;
}

// ------------------------------------------------------- secret tripwire

// Returns a warning string if the input looks like a seed phrase or
// private key, else null. Never echoes the secret back.
function secretWarning(input) {
  if (!input) return null;
  const s = String(input).trim();
  const words = s.split(/\s+/).filter(Boolean);
  if (
    [12, 15, 18, 21, 24].includes(words.length) &&
    words.every((w) => /^[a-z]{3,8}$/.test(w))
  ) {
    return (
      `STOP. That looks like a ${words.length}-word seed phrase. ` +
      "Never type it into any tool, website, or chat — anyone who " +
      "sees it owns the wallet. This tool does not need it, did not " +
      "store it, and sends nothing anywhere. If you pasted it " +
      "anywhere else, move your funds to a new wallet now."
    );
  }
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(s)) {
    return (
      "STOP. That looks like a private key (64 hex characters). " +
      "Never paste it into any tool or website. This tool does not " +
      "need it and did not store it. If you shared it anywhere " +
      "else, move your funds to a new wallet now."
    );
  }
  if (/^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(s)) {
    return (
      "STOP. That looks like a WIF private key, not an address. " +
      "Never paste it into any tool or website. This tool does not " +
      "need it and did not store it."
    );
  }
  return null;
}

// ---------------------------------------------------------------- base58

const B58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const XRP_ALPHABET =
  "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

function base58Decode(str, alphabet = B58_ALPHABET) {
  let zeros = 0;
  while (zeros < str.length && str[zeros] === alphabet[0]) zeros++;
  const bytes = [0];
  for (const ch of str) {
    const val = alphabet.indexOf(ch);
    if (val === -1) return null;
    let carry = val;
    for (let i = 0; i < bytes.length; i++) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  const out = Buffer.alloc(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[zeros + i] = bytes[bytes.length - 1 - i];
  }
  // Trim the placeholder zero when the value itself was zero.
  return zeros === str.length ? Buffer.alloc(zeros) : out;
}

function base58Encode(buf, alphabet = B58_ALPHABET) {
  let zeros = 0;
  while (zeros < buf.length && buf[zeros] === 0) zeros++;
  const digits = [0];
  for (const byte of buf) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i] << 8;
      digits[i] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = alphabet[0].repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += alphabet[digits[i]];
  return zeros === buf.length ? alphabet[0].repeat(zeros) : out;
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

// Decode a base58check string; returns { version, payload } or null.
function base58CheckDecode(str, alphabet = B58_ALPHABET) {
  const raw = base58Decode(str, alphabet);
  if (!raw || raw.length < 5) return null;
  const body = raw.subarray(0, raw.length - 4);
  const checksum = raw.subarray(raw.length - 4);
  const expected = sha256(sha256(body)).subarray(0, 4);
  if (!checksum.equals(expected)) return null;
  return { version: body[0], payload: body.subarray(1), body };
}

function base58CheckEncode(version, payload, alphabet = B58_ALPHABET) {
  const body = Buffer.concat([Buffer.from([version]), payload]);
  const checksum = sha256(sha256(body)).subarray(0, 4);
  return base58Encode(Buffer.concat([body, checksum]), alphabet);
}

// ---------------------------------------------------------------- bech32

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) chk ^= GEN[i];
    }
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

// Returns { hrp, data, encoding: "bech32"|"bech32m" } or null.
function bech32Decode(str) {
  if (str.length < 8 || str.length > 90) return null;
  if (str !== str.toLowerCase() && str !== str.toUpperCase()) return null;
  const s = str.toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) return null;
  const hrp = s.slice(0, pos);
  const data = [];
  for (const c of s.slice(pos + 1)) {
    const v = BECH32_CHARSET.indexOf(c);
    if (v === -1) return null;
    data.push(v);
  }
  const polymod = bech32Polymod(bech32HrpExpand(hrp).concat(data));
  if (polymod === 1) return { hrp, data: data.slice(0, -6), encoding: "bech32" };
  if (polymod === 0x2bc830a3)
    return { hrp, data: data.slice(0, -6), encoding: "bech32m" };
  return null;
}

function bech32Encode(hrp, data, encoding = "bech32") {
  const constVal = encoding === "bech32m" ? 0x2bc830a3 : 1;
  const values = bech32HrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const polymod = bech32Polymod(values) ^ constVal;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((polymod >> (5 * (5 - i))) & 31);
  return (
    hrp + "1" + data.concat(checksum).map((v) => BECH32_CHARSET[v]).join("")
  );
}

// ------------------------------------------------- keccak-256 (for EIP-55)
// Node's crypto has SHA3-256, but Ethereum uses original Keccak
// padding — different hash. Small pure-JS Keccak-f1600, BigInt lanes.

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15,
  21, 8, 18, 2, 61, 56, 14,
];
const MASK64 = (1n << 64n) - 1n;

function rotl64(x, n) {
  if (n === 0) return x;
  const b = BigInt(n);
  return ((x << b) | (x >> (64n - b))) & MASK64;
}

function keccakF1600(state) {
  for (let round = 0; round < 24; round++) {
    const c = [];
    for (let x = 0; x < 5; x++) {
      c[x] =
        state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    const d = [];
    for (let x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i++) state[i] ^= d[i % 5];
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[i], KECCAK_ROT[i]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        state[i] =
          b[i] ^ (~b[((x + 1) % 5) + 5 * y] & b[((x + 2) % 5) + 5 * y]);
        state[i] &= MASK64;
      }
    }
    state[0] ^= KECCAK_RC[round];
  }
}

function keccak256(input) {
  const rate = 136; // 1088 bits for 256-bit output
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  const padded = Buffer.alloc(
    buf.length + (rate - (buf.length % rate)),
    0
  );
  buf.copy(padded);
  padded[buf.length] |= 0x01; // Keccak domain separation
  padded[padded.length - 1] |= 0x80;
  const state = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      state[i] ^= padded.readBigUInt64LE(off + i * 8);
    }
    keccakF1600(state);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(state[i], i * 8);
  return out;
}

// ------------------------------------------------------- address checking

// Identify + validate one address. Returns
// { coin, valid, detail } — valid means format/checksum checks out,
// NOT that the address belongs to who you think. Nothing can prove that.
function checkAddress(rawInput) {
  const input = String(rawInput || "").trim();
  if (!input) return { coin: null, valid: false, detail: "empty input" };

  // ETH / EVM
  if (/^0x[0-9a-fA-F]{40}$/.test(input)) {
    const hex = input.slice(2);
    const lower = hex.toLowerCase();
    if (hex === lower || hex === hex.toUpperCase()) {
      return {
        coin: "ETH/EVM",
        valid: true,
        detail:
          "format OK, but no EIP-55 checksum (all one case) — a " +
          "typo or swap would not be caught by the address itself",
      };
    }
    const hash = keccak256(lower).toString("hex");
    let checksummed = "";
    for (let i = 0; i < 40; i++) {
      checksummed +=
        parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
    }
    if (hex === checksummed) {
      return { coin: "ETH/EVM", valid: true, detail: "EIP-55 checksum valid" };
    }
    return {
      coin: "ETH/EVM",
      valid: false,
      detail:
        "EIP-55 checksum INVALID — characters were changed after " +
        "this address was checksummed. Do not send.",
    };
  }
  if (/^0x/.test(input)) {
    return {
      coin: "ETH/EVM",
      valid: false,
      detail: "starts with 0x but is not 40 hex characters",
    };
  }

  // Bech32 family (BTC / LTC segwit + taproot)
  const lower = input.toLowerCase();
  if (/^(bc1|tb1|ltc1)/.test(lower)) {
    const dec = bech32Decode(input);
    const coin = lower.startsWith("ltc1") ? "LTC" : "BTC";
    if (!dec) {
      return {
        coin,
        valid: false,
        detail:
          "bech32 checksum INVALID — characters were changed after " +
          "this address was created. Do not send.",
      };
    }
    const witnessVersion = dec.data[0];
    if (witnessVersion === 0 && dec.encoding !== "bech32") {
      return { coin, valid: false, detail: "v0 address must use bech32, not bech32m" };
    }
    if (witnessVersion === 1 && dec.encoding !== "bech32m") {
      return { coin, valid: false, detail: "taproot (v1) address must use bech32m" };
    }
    const kind =
      witnessVersion === 1 ? "taproot" : witnessVersion === 0 ? "segwit" : `witness v${witnessVersion}`;
    return { coin, valid: true, detail: `${kind} ${dec.encoding} checksum valid` };
  }

  // XRP (own base58 alphabet, starts with r)
  if (/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(input)) {
    const dec = base58CheckDecode(input, XRP_ALPHABET);
    if (dec && dec.version === 0x00 && dec.payload.length === 20) {
      return { coin: "XRP", valid: true, detail: "base58check checksum valid" };
    }
    return {
      coin: "XRP",
      valid: false,
      detail: "looks like an XRP address but the checksum fails. Do not send.",
    };
  }

  // Base58check family: BTC / LTC / DOGE legacy + P2SH
  if (/^[1-9A-HJ-NP-Za-km-z]{26,35}$/.test(input)) {
    const dec = base58CheckDecode(input);
    if (dec && dec.payload.length === 20) {
      const byVersion = {
        0x00: ["BTC", "legacy P2PKH"],
        0x05: ["BTC", "P2SH"],
        0x30: ["LTC", "legacy P2PKH"],
        0x32: ["LTC", "P2SH"],
        0x1e: ["DOGE", "legacy P2PKH"],
        0x16: ["DOGE", "P2SH"],
      };
      const hit = byVersion[dec.version];
      if (hit) {
        return {
          coin: hit[0],
          valid: true,
          detail: `${hit[1]} base58check checksum valid`,
        };
      }
      return {
        coin: null,
        valid: false,
        detail: `base58check checksum valid but unknown version byte 0x${dec.version.toString(16)}`,
      };
    }
    // Not base58check — could be Solana (raw 32-byte base58, no checksum)
    const raw = base58Decode(input);
    if (raw && raw.length === 32 && input.length >= 32 && input.length <= 44) {
      return {
        coin: "SOL",
        valid: true,
        detail:
          "Solana format OK (32 bytes). Solana addresses carry no " +
          "checksum, so only the copied-vs-pasted comparison " +
          "protects you",
      };
    }
    return {
      coin: null,
      valid: false,
      detail:
        "base58-shaped but checksum fails and not a 32-byte Solana " +
        "address. Characters may have been changed. Do not send.",
    };
  }

  return {
    coin: null,
    valid: false,
    detail: "not a recognized BTC/ETH/SOL/LTC/DOGE/XRP address format",
  };
}

// ------------------------------------------------------------- comparison

function firstLast(s) {
  const t = String(s).trim();
  return { first6: t.slice(0, 6), last6: t.slice(-6), length: t.length };
}

// Normalize only where case truly doesn't change the address:
// bech32 (all-upper == all-lower) and ETH hex. Base58 stays exact.
function normalizeForCompare(s) {
  const t = String(s).trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(t)) return t.toLowerCase();
  if (/^(bc1|tb1|ltc1)/i.test(t)) return t.toLowerCase();
  return t;
}

function compareAddresses(copiedRaw, pastedRaw) {
  const copied = String(copiedRaw || "").trim();
  const pasted = String(pastedRaw || "").trim();
  const match = normalizeForCompare(copied) === normalizeForCompare(pasted);
  const caseOnly = match && copied !== pasted;

  const diffs = [];
  if (!match) {
    const a = normalizeForCompare(copied);
    const b = normalizeForCompare(pasted);
    const n = Math.max(a.length, b.length);
    for (let i = 0; i < n; i++) {
      if (a[i] !== b[i]) diffs.push(i);
    }
  }
  const c = firstLast(copied);
  const p = firstLast(pasted);
  const sameEnds =
    !match && c.first6 === p.first6 && c.last6 === p.last6;

  return {
    match,
    caseOnly,
    sameEnds,
    diffCount: diffs.length,
    firstDiff: diffs.length ? diffs[0] : null,
    copied: { address: copied, ...c, check: checkAddress(copied) },
    pasted: { address: pasted, ...p, check: checkAddress(pasted) },
  };
}

function markerLine(a, b) {
  const na = normalizeForCompare(a);
  const nb = normalizeForCompare(b);
  const n = Math.max(na.length, nb.length);
  let out = "";
  for (let i = 0; i < n; i++) out += na[i] === nb[i] ? " " : "^";
  return out;
}

// ---------------------------------------------------------------- output

const RULE = "─".repeat(64);

function printCompare(r) {
  console.log(RULE);
  console.log("  Clipboard Guard — did the address change when you pasted?");
  console.log(RULE);
  console.log("");
  console.log(`  Copied:  ${r.copied.address}`);
  console.log(`  Pasted:  ${r.pasted.address}`);
  if (!r.match) console.log(`           ${markerLine(r.copied.address, r.pasted.address)}`);
  console.log("");
  console.log(
    `  Copied first 6 / last 6:  ${r.copied.first6} … ${r.copied.last6}` +
      `  (${r.copied.length} chars${r.copied.check.coin ? ", " + r.copied.check.coin : ""})`
  );
  console.log(
    `  Pasted first 6 / last 6:  ${r.pasted.first6} … ${r.pasted.last6}` +
      `  (${r.pasted.length} chars${r.pasted.check.coin ? ", " + r.pasted.check.coin : ""})`
  );
  console.log("");

  if (r.match) {
    console.log("  ✓ MATCH — Addresses match — still send a small test");
    console.log("    amount first for large payments.");
    if (r.caseOnly) {
      console.log("    (Only letter case differs, which does not change");
      console.log("    this address type.)");
    }
    if (!r.pasted.check.valid) {
      console.log("");
      console.log(`  ⚠ But the address itself fails validation: ${r.pasted.check.detail}.`);
      console.log("    Matching a bad address still loses money. Recheck");
      console.log("    where you copied it from.");
    }
  } else {
    console.log("  ✗✗ MISMATCH — DO NOT SEND.");
    console.log("    The pasted address is NOT the address you copied.");
    console.log(
      `    ${r.diffCount} character position(s) differ` +
        (r.firstDiff !== null ? `, starting at position ${r.firstDiff + 1}.` : ".")
    );
    if (r.sameEnds) {
      console.log("");
      console.log("    They share the same first 6 and last 6 characters —");
      console.log("    that is deliberate. Hijack malware and fake wallet");
      console.log("    pages generate lookalike addresses so a quick glance");
      console.log("    passes. The middle is where the theft hides.");
    }
    if (
      r.copied.check.coin &&
      r.pasted.check.coin &&
      r.copied.check.coin !== r.pasted.check.coin
    ) {
      console.log("");
      console.log(
        `    They aren't even the same coin: copied looks like ` +
          `${r.copied.check.coin}, pasted looks like ${r.pasted.check.coin}.`
      );
    }
    console.log("");
    console.log("    What to do: do not send. Re-copy from the source,");
    console.log("    paste again, and compare first 6 / last 6 — and the");
    console.log("    middle — before sending. If it changes again, the");
    console.log("    device or page is compromised: stop, use a clean");
    console.log("    device, and scan for malware. Crypto sends cannot");
    console.log("    be reversed or recovered.");
  }
  console.log("");
  console.log("  Free invoice + email scam checks: https://domainlaurel.com");
  console.log(RULE);
}

function printSingle(address, check) {
  console.log(RULE);
  console.log("  Clipboard Guard — single address check");
  console.log(RULE);
  console.log("");
  console.log(`  Address: ${address}`);
  const fl = firstLast(address);
  console.log(`  First 6 / last 6: ${fl.first6} … ${fl.last6}  (${fl.length} chars)`);
  console.log("");
  if (check.valid) {
    console.log(`  ✓ ${check.coin} — ${check.detail}.`);
    console.log("");
    console.log("    Format checks out. That does NOT prove it belongs to");
    console.log("    who you think — a scammer's address is perfectly");
    console.log("    formatted too. Compare copied vs pasted, and send a");
    console.log("    small test amount first for large payments.");
  } else {
    console.log(`  ✗ INVALID${check.coin ? " (" + check.coin + ")" : ""} — ${check.detail}`);
    console.log("");
    console.log("    Do not send to this. Re-copy the address from the");
    console.log("    source and check again.");
  }
  console.log("");
  console.log("  Free invoice + email scam checks: https://domainlaurel.com");
  console.log(RULE);
}

const HELP = `clipboard-guard — did the address change when you pasted it?

FREE. Works offline. Sends nothing anywhere. Never asks for seed
phrases or private keys.

Compare copied vs pasted (the hijack check):
  clipboard-guard <copied-address> <pasted-address>
  clipboard-guard --from <copied> --to <pasted>

Validate one address (BTC / ETH / SOL / LTC / DOGE / XRP):
  clipboard-guard <address>

Options:
  --json    machine-readable output
            (exit 0 = match/valid, 1 = invalid format,
             2 = MISMATCH or secret pasted — do not send)

The 6-and-6 rule: after pasting any payment address, compare the
first 6 and last 6 characters against the original — then check the
middle too, because hijackers fake the ends. This tool does the
full character-by-character comparison for you.

Even on a match: send a small test amount first for large payments.
No tool can declare a payment "safe."

More free scam checks: https://domainlaurel.com
`;

function main(argv) {
  const o = parseArgs(argv);
  if (o.help || (!o.copied && !o.pasted)) {
    console.log(HELP);
    return o.help ? 0 : 1;
  }

  for (const input of [o.copied, o.pasted]) {
    const warn = secretWarning(input);
    if (warn) {
      if (o.json) {
        console.log(JSON.stringify({ verdict: "SECRET_PASTED", warning: warn }, null, 2));
      } else {
        console.log(RULE);
        console.log("  ✗✗ " + warn);
        console.log(RULE);
      }
      return 2;
    }
  }

  if (o.copied && o.pasted) {
    const r = compareAddresses(o.copied, o.pasted);
    if (o.json) {
      console.log(
        JSON.stringify(
          {
            verdict: r.match ? "MATCH" : "MISMATCH_DO_NOT_SEND",
            match: r.match,
            caseOnly: r.caseOnly,
            sameFirst6Last6: r.sameEnds,
            diffCount: r.diffCount,
            firstDiffPosition: r.firstDiff === null ? null : r.firstDiff + 1,
            copied: {
              address: r.copied.address,
              first6: r.copied.first6,
              last6: r.copied.last6,
              coin: r.copied.check.coin,
              formatValid: r.copied.check.valid,
              detail: r.copied.check.detail,
            },
            pasted: {
              address: r.pasted.address,
              first6: r.pasted.first6,
              last6: r.pasted.last6,
              coin: r.pasted.check.coin,
              formatValid: r.pasted.check.valid,
              detail: r.pasted.check.detail,
            },
            advice: r.match
              ? "Addresses match — still send a small test amount first for large payments."
              : "DO NOT SEND. The pasted address is not the address you copied.",
          },
          null,
          2
        )
      );
    } else {
      printCompare(r);
    }
    if (!r.match) return 2;
    return r.pasted.check.valid ? 0 : 1;
  }

  const address = (o.copied || o.pasted).trim();
  const check = checkAddress(address);
  if (o.json) {
    const fl = firstLast(address);
    console.log(
      JSON.stringify(
        {
          verdict: check.valid ? "FORMAT_VALID" : "FORMAT_INVALID",
          address,
          first6: fl.first6,
          last6: fl.last6,
          coin: check.coin,
          formatValid: check.valid,
          detail: check.detail,
          advice: check.valid
            ? "Format checks out; that does not prove ownership. Compare copied vs pasted and send a small test amount first."
            : "Do not send to this address.",
        },
        null,
        2
      )
    );
  } else {
    printSingle(address, check);
  }
  return check.valid ? 0 : 1;
}

if (require.main === module) {
  process.exit(main(process.argv.slice(2)));
}

module.exports = {
  parseArgs,
  secretWarning,
  base58Decode,
  base58Encode,
  base58CheckDecode,
  base58CheckEncode,
  bech32Decode,
  bech32Encode,
  keccak256,
  checkAddress,
  compareAddresses,
  firstLast,
  XRP_ALPHABET,
};
