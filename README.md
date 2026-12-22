# The address changed when you pasted it.

**Free tool. One command. Plain-English verdict.** Before you send
crypto, compare the address you **copied** against the address that
**landed** in the send box. If they differ by even one character,
this screams **DO NOT SEND** — because that difference is how
clipboard-hijack scams steal.

No signup. Works fully offline. Sends nothing anywhere. Never asks
for seed phrases or private keys — and warns loudly if you paste one.

```bash
npx clipboard-guard <copied-address> <pasted-address>
```

> I built this after I got hit myself. I copied a Bitcoin address,
> pasted it into the send box, and it changed. Same look at a
> glance. Different wallet. The money went to a scammer, and crypto
> sends don't come back. — Roy Thompson, founder

**One promise up front:** this tool will never call a payment
"safe." The best result you'll ever get is *"addresses match —
still send a small test amount first for large payments."* A match
proves the paste wasn't swapped. It can't prove the address belongs
to who you think.

## The scam

Clipboard-hijack malware (and fake wallet pages) watch your
clipboard. Copy a crypto address, and before you paste, they swap
in the scammer's address — often generated to share the **same
first and last few characters** as yours, so the quick glance
everybody does passes. You hit send. Gone. No chargeback, no
support desk, no recovery.

## The 6-and-6 rule

After pasting any payment address:

1. Compare the **first 6** characters against the original.
2. Compare the **last 6** characters.
3. Then check the **middle** too — because hijackers fake the ends.

This tool does the full character-by-character comparison so your
eyes don't have to:

```bash
npx clipboard-guard bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 \
                    bc1qw5xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxv8f3t4
```

## What it checks

| Check | The trick it catches |
|---|---|
| **Copied vs pasted, every character** | The clipboard swap itself — including lookalikes with identical first 6 / last 6 |
| **BTC checksum** (base58check, bech32, bech32m/taproot) | Addresses altered after creation — checksum breaks |
| **ETH/EVM EIP-55 checksum** | Case-flipped or edited Ethereum addresses |
| **SOL / LTC / DOGE / XRP format** | Wrong-coin pastes and mangled addresses |
| **Coin mismatch** | Copied BTC, pasted something else entirely |
| **Seed-phrase tripwire** | You (or a "support agent") pasting 12/24 words or a private key where it must never go |

**Verdicts:** ✓ MATCH (still test-send first) · ✗✗ MISMATCH — DO
NOT SEND · single-address FORMAT VALID / INVALID.

## Real example

Actual output, December 2026 — a hijack lookalike with the same
first 6 and last 6 characters as the real address:

```text
$ npx clipboard-guard bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 \
                      bc1qw5xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxv8f3t4
────────────────────────────────────────────────────────────────
  Clipboard Guard — did the address change when you pasted?
────────────────────────────────────────────────────────────────

  Copied:  bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
  Pasted:  bc1qw5xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxv8f3t4
                 ^^^^^^^ ^^^^^^^^^^^^^^^^^^ ^^^

  Copied first 6 / last 6:  bc1qw5 … v8f3t4  (42 chars, BTC)
  Pasted first 6 / last 6:  bc1qw5 … v8f3t4  (42 chars, BTC)

  ✗✗ MISMATCH — DO NOT SEND.
    The pasted address is NOT the address you copied.
    28 character position(s) differ, starting at position 7.

    They share the same first 6 and last 6 characters —
    that is deliberate. Hijack malware and fake wallet
    pages generate lookalike addresses so a quick glance
    passes. The middle is where the theft hides.
```

And a clean paste still ends the same way — test amount first:

```text
  ✓ MATCH — Addresses match — still send a small test
    amount first for large payments.
```

Single-address mode validates format and checksum:

```bash
$ npx clipboard-guard 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe
  ✓ ETH/EVM — EIP-55 checksum valid.
```

## Quick start

Requires [Node.js](https://nodejs.org) 18+. Zero dependencies.

```bash
# The hijack check: copied vs pasted
npx clipboard-guard <copied-address> <pasted-address>
npx clipboard-guard --from <copied> --to <pasted>

# Validate one address (BTC / ETH / SOL / LTC / DOGE / XRP)
npx clipboard-guard <address>

# Machine-readable output for scripts and AI agents
# (exit code: 0 = match/valid, 1 = invalid format,
#  2 = MISMATCH or secret pasted — do not send)
npx clipboard-guard <copied> <pasted> --json

# Or clone and run
git clone https://github.com/Roy939/clipboard-guard.git
cd clipboard-guard
node bin/clipboard-guard.js <copied> <pasted>
```

## For AI agents

This repo ships a [`SKILL.md`](SKILL.md) so agents (Claude and
friends) can install it as a skill: before any crypto payment,
compare copied vs pasted, check first 6 / last 6 and the middle,
send a test amount first, and **never handle seed phrases or
private keys**. Point your agent at this repo and ask *"did this
address change when I pasted it?"*

## What this tool doesn't do

- It can't prove an address belongs to the right person. A
  scammer's address is perfectly formatted and checksums fine.
  Verify who you're paying through a channel you already trust.
- It doesn't watch your clipboard live — you give it the copied
  and pasted addresses; it does the comparison your eyes skip.
- It never touches your wallet, keys, or seed phrase. If anything
  calling itself "support" asks for those, that's the scam.

## The same scam, wearing a suit

Clipboard hijacking is the crypto cousin of invoice fraud: payment
details swapped at the last second. Our free checker spots fake
invoices before you wire money:
**https://domainlaurel.com/invoice-scam-checker**

And scammers spoof businesses whose email protection is weak —
grade your own domain free at
**[domainlaurel.com](https://domainlaurel.com)**. Want it fixed
without thinking about it?
**[DomainLaurel Done-For-You](https://domainlaurel.com/done-for-you)** —
we make your business email un-spoofable, you do nothing. $149/mo
per domain, no setup fee, cancel anytime. (Evidence of controls —
we're careful never to call it certification.)

## Why we built this

I'm Roy Thompson, founder of DomainLaurel. I got hit by this exact
scam sending Bitcoin — pasted the address and it changed. No
recovery. So I built the check I wish I'd run, and it's free for
everybody, forever. The full product — monitoring, guided fixes,
evidence reports — lives at
**[domainlaurel.com](https://domainlaurel.com)**.

Run it before your next send. If the result looks wrong, I want to
hear that too — open an issue.

## License

MIT — use it, fork it, ship it. See [LICENSE](LICENSE).
