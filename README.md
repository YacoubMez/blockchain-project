# Blockchain with ECDSA and EdDSA signed transactions

A small blockchain written in TypeScript where every transaction is signed with either **ECDSA (secp256k1)** or **EdDSA (Ed25519)**, and both schemes live side by side in the same chain.

The point of the project is to understand how digital signatures actually work, so the cryptography is **implemented from scratch**: modular arithmetic, elliptic-curve point addition, scalar multiplication, key generation, signing and verification. Node's `crypto` module is only used for the SHA-256 / SHA-512 hash functions and for a secure random number generator. No elliptic-curve library is used.

> Academic project for the **ARMO** module (M1 SSI), topic proposed by Dr Djamila Dahmani.
> This is an educational implementation. **Do not use it to protect real keys or money** (see [Limitations](#limitations)).

---

## Table of contents

1. [What the project does](#what-the-project-does)
2. [Quick start](#quick-start)
3. [Using the command-line app](#using-the-command-line-app)
4. [Project structure](#project-structure)
5. [How it works](#how-it-works)
6. [Tests](#tests)
7. [Limitations](#limitations)
8. [References](#references)

---

## What the project does

- Generates key pairs for two signature schemes: ECDSA on secp256k1 (the curve used by Bitcoin) and EdDSA on Ed25519 (RFC 8032).
- Signs and verifies messages with both schemes, using only our own curve and field arithmetic.
- Hardens the signatures against known attacks: deterministic nonces (RFC 6979), the low-`s` rule against malleability, a Montgomery ladder for secret scalars, and a cofactored EdDSA check that refuses small-order public keys.
- Builds **transactions** (sender, receiver, amount, timestamp, account nonce, public key, signature) that are signed by the sender's wallet. The account nonce stops a transaction from being replayed.
- Groups transactions into **blocks** with a Merkle root, and links blocks together by hash.
- Mines blocks with a **proof of work** (the block hash must start with a number of zeros).
- Validates the whole chain: hashes, links, Merkle roots, proof of work, every signature and the order of each sender's nonces.
- Lets an ECDSA user and an EdDSA user exchange transactions in the same network, through a simple interactive command-line interface.

## Quick start

### Requirements

- [Node.js](https://nodejs.org/) 18 or newer (developed and tested with Node 22)
- npm

### Install, build, run

```bash
git clone https://github.com/YacoubMez/blockchain-project.git
cd blockchain-project

npm install        # installs TypeScript, Vitest and the Node typings
npm run build      # compiles src/ to dist/
npm start          # launches the interactive blockchain CLI
```

### Available scripts

| Command | What it does |
| --- | --- |
| `npm run build` | Compiles the TypeScript sources in `src/` to JavaScript in `dist/` |
| `npm start` | Runs the compiled app (`node dist/main.js`). Run `npm run build` first |
| `npm run dev` | Recompiles automatically on every change (`tsc --watch`) |
| `npm test` | Runs the test suite in watch mode |
| `npm run test:run` | Runs the test suite once and exits |

## Using the command-line app

`npm start` opens a prompt. A typical session creates one wallet of each type, sends a transaction in each direction, mines a block and checks the chain:

```text
blockchain> wallet alice ecdsa
Wallet 'alice' created successfully.
Address: 3af742f2cf9d9068...1610666
Algorithm: ECDSA
blockchain> wallet bob eddsa
Wallet 'bob' created successfully.
Address: 8b5edc4199061...e609decc
Algorithm: EdDSA
blockchain> send alice bob 10
Transaction accepted into pending pool
blockchain> send bob alice 4.5
Transaction accepted into pending pool
blockchain> mine
blockchain> chain
Blockchain contains 2 blocks.
== BLOCK 0 ==  Hash: 000c4ce9e37e...  Nonce: 954   Transactions: 0
== BLOCK 1 ==  Hash: 000af929197d...  Nonce: 7812  Transactions: 2
   Transaction 1  alice -> bob  10    Scheme: ECDSA
   Transaction 2  bob -> alice  4.5   Scheme: EdDSA
blockchain> verify
Blockchain is valid.
```

(Addresses, hashes and nonces will differ on every run. Output is shortened here.)

### Commands

| Command | Description |
| --- | --- |
| `wallet <name> <ecdsa\|eddsa>` | Create a wallet that signs with the chosen scheme |
| `wallets` | List the wallets and their addresses |
| `send <from> <to> <amount>` | Create a signed transaction (with the sender's next nonce) and put it in the pending pool |
| `pending` | Show the transactions waiting to be mined |
| `mine` | Mine a block with the pending transactions (3 per block at most) |
| `chain` | Print every block and its transactions |
| `verify` | Re-check the whole chain |
| `help` | Show the command list |
| `exit` | Quit |

The mining difficulty is set to 3 (the hash must start with three `0` hex digits) in `src/main.ts`. Each extra digit makes mining 16 times slower on average, so values above 5 or 6 are painful.

## Project structure

```text
blockchain-project/
├── package.json
├── tsconfig.json
├── src/
│   ├── main.ts                      # interactive command-line application
│   ├── math/
│   │   └── modular.ts               # mod, modAdd/Sub/Mul, modPow, modInverse
│   ├── curves/
│   │   ├── secp256k1_parameter.ts   # p, a, b, base point G, order n
│   │   ├── secp256k1.ts             # Weierstrass curve: add, scalar multiply, Montgomery ladder, key generation
│   │   ├── ed25519_parameter.ts     # p, d, base point B, order L, identity
│   │   ├── ed25519.ts               # twisted Edwards curve: add, scalar multiply, Montgomery ladder
│   │   └── shared_utility.ts        # Point type, point encoding/decoding, little-endian helpers
│   ├── crypto/
│   │   ├── ecdsa.ts                 # ECDSA: hash, sign (low-s), verify
│   │   ├── rfc6979.ts               # deterministic nonce generation (RFC 6979)
│   │   └── eddsa.ts                 # EdDSA (RFC 8032): key derivation, sign, verify
│   └── blockchain/
│       ├── crypto_provider.ts       # interface shared by both signature schemes
│       ├── ecdsa_provider.ts        # adapter: ECDSA behind the interface
│       ├── eddsa_provider.ts        # adapter: EdDSA behind the interface
│       ├── wallet.ts                # key pair + address
│       ├── transaction.ts           # signed transaction, with account nonce
│       ├── block.ts                 # Merkle root, block hash, proof of work
│       └── chain.ts                 # transaction pool, nonce check, mining, chain validation
├── bench/
│   └── ladder_timing.ts             # timing vs number of 1 bits: double-and-add vs ladder
└── test/
    ├── ecdsa.test.ts                # secp256k1 + ECDSA tests (15)
    ├── eddsa.test.ts                # Ed25519 + EdDSA tests (24)
    ├── rfc8032.test.ts              # official RFC 8032 test vectors (20)
    ├── rfc6979.test.ts              # RFC 6979 nonce vectors + deterministic ECDSA (9)
    ├── low_s.test.ts                # low-s rule / malleability (5)
    ├── ladder.test.ts               # Montgomery ladder = double-and-add (26)
    ├── eddsa_hardening.test.ts      # small-order keys, cofactored verification (7)
    ├── merkle.test.ts               # Merkle tree (6)
    └── replay.test.ts               # account nonce, replay protection, chain validity (11)
```

The code is organised in layers, and each layer only uses the ones below it:

```text
main.ts (CLI)
   │
chain.ts / block.ts / transaction.ts / wallet.ts        blockchain
   │
crypto_provider.ts  ←  ecdsa_provider.ts, eddsa_provider.ts
   │
ecdsa.ts, eddsa.ts                                      signatures
   │
secp256k1.ts, ed25519.ts, shared_utility.ts             curves
   │
modular.ts                                              arithmetic
```

## How it works

### 1. Finite-field arithmetic (`math/modular.ts`)

Everything happens modulo a large prime `p`. JavaScript's `%` operator can return negative values, so `mod` normalises the result to `[0, p-1]`. `modPow` uses exponentiation by squaring, and `modInverse` uses the extended Euclidean algorithm: it keeps the Bézout coefficients while running Euclid, and the last coefficient is the inverse. It throws if the inverse does not exist.

### 2. The two curves

| | secp256k1 (ECDSA) | Ed25519 (EdDSA) |
| --- | --- | --- |
| Equation | `y² = x³ + 7` | `-x² + y² = 1 + d·x²·y²` |
| Prime `p` | `2²⁵⁶ - 2³² - 977` | `2²⁵⁵ - 19` |
| Group order of the base point | `n` (about 2²⁵⁶) | `L` (about 2²⁵²) |
| Neutral element | point at infinity (`null`) | `(0, 1)` |
| Addition | chord and tangent, 4 cases to handle | one unified formula for every pair of points |

Both curves implement **scalar multiplication** `k·P` in two ways. Double-and-add reads the scalar bit by bit, doubles the point at each step and adds it when the bit is 1. It is fast but its running time depends on the number of 1 bits, so it is only used on public values (verification). For **secret** scalars (private keys, nonces) the code uses a **Montgomery ladder**, which does one addition and one doubling for every bit. Public keys are made this way: `Q = d·G`. Going back from `Q` to `d` is the discrete logarithm problem, which is what the security rests on.

Measured on 255-bit scalars (median of 40 runs, `npx vite-node bench/ladder_timing.ts`):

| | 1 bit set | 255 bits set | slowest / fastest |
| --- | --- | --- | --- |
| secp256k1, double-and-add | 5.2 ms | 10.0 ms | x1.93 |
| secp256k1, ladder | 10.2 ms | 10.1 ms | x1.02 |
| Ed25519, double-and-add | 10.1 ms | 19.9 ms | x1.97 |
| Ed25519, ladder | 19.6 ms | 19.6 ms | x1.01 |

The ladder removes this leak, at the price of being roughly 1.3 times slower than the average double-and-add. It is not truly constant-time, see [Limitations](#limitations).

### 3. ECDSA (`crypto/ecdsa.ts`)

With private key `d`, public key `Q = d·G`, and `z` the SHA-256 hash of the message:

- **Sign:** derive a nonce `k` (deterministic, RFC 6979, see below), compute `R = k·G`, `r = x(R) mod n`, then `s = k⁻¹ (z + r·d) mod n`. The signature is `(r, s)`.
- **Verify:** compute `w = s⁻¹`, `u₁ = z·w`, `u₂ = r·w`, then `X = u₁·G + u₂·Q`. The signature is valid if `x(X) mod n = r`.

Why it works: `u₁·G + u₂·Q = (z + r·d)·s⁻¹·G = k·G = R`.

**The nonce.** `k` must be unique and unpredictable for every signature: if the same `k` is used twice with the same key, the private key can be computed from the two signatures. To avoid depending on a random number generator, `k` is derived with the deterministic construction of RFC 6979 (`crypto/rfc6979.ts`): an HMAC-SHA-256 generator seeded with the private key and the message hash. The same key and message always give the same signature, and different messages give unrelated nonces.

**Low-`s` rule.** Since `x(-R) = x(R)`, if `(r, s)` is valid then `(r, n - s)` is valid too: anyone can turn a signature into a different one without the key (malleability), which changes the transaction's Merkle leaf. As in Bitcoin (BIP 62 / BIP 146), `sign` always returns the smaller `s` (`s ≤ (n-1)/2`) and `verify` rejects the other one.

The verifier also rejects bad inputs: wrong lengths, `r` or `s` outside `[1, n-1]`, `s` above `(n-1)/2`, and public keys that are not on the curve.

### 4. EdDSA (`crypto/eddsa.ts`)

Follows RFC 8032 for Ed25519:

- **Keys:** the private key is a 32-byte seed. `SHA-512(seed)` is split in two halves. The first half is "clamped" (bits cleared and set) to give the secret scalar `a`. The second half is a `prefix` used to derive nonces. The public key is `A = a·B`, encoded on 32 bytes.
- **Sign:** `r = SHA-512(prefix ‖ M) mod L`, `R = r·B`, `k = SHA-512(R ‖ A ‖ M) mod L`, `S = (r + k·a) mod L`. The signature is `R ‖ S` (64 bytes).
- **Verify:** decode `R` and `A`, check that `S < L`, refuse a public key of small order, and check the cofactored equation `8·S·B = 8·(R + k·A)`.

The cofactor is 8, so the curve has 8 points of small order (the "torsion" points, the identity among them). Two details of the verification come from this. The RFC's reference equation is the cofactored one, and with it single and batch verification always agree. And if the public key is a small-order point, `k·A` is a torsion point whatever `k` is, so a signature like `R = identity, S = 0` verifies for any message: the code refuses such keys (`8·A = identity`). OpenSSL accepts that signature.

Unlike ECDSA, the nonce is **deterministic** (derived from the secret prefix and the message), so a bad random number generator cannot make the signer reuse a nonce.

### 5. Wallets and transactions

A **wallet** holds a key pair and exposes an address, which is `SHA-256(algorithm ‖ publicKey)`. A **transaction** contains `from`, `to`, `amount`, `timestamp`, `nonce`, `algorithm` and `publicKey`. The signed message is the JSON of these fields, so changing any of them breaks the signature. The chain checks three things on every transaction: the address matches the public key, the signature is valid for that key, and the nonce is the expected one.

**Replay protection.** The `nonce` is an account counter: the first transaction of an address carries 0, the next 1, and so on. The chain only accepts the nonce it expects next for that sender (`getNextNonce`: transactions already in blocks plus those pending). A valid transaction that is sent a second time carries a used nonce and is refused, and `isChainValid()` re-checks the order of nonces in every block, so a block that replays a transaction is detected even if its proof of work is correct.

The `CryptoProvider` interface (`algorithm`, `generateKeys`, `sign`, `verify`) hides the differences between the two schemes. The chain looks up the right provider from the transaction's `algorithm` field, which is how ECDSA and EdDSA transactions can sit in the same block.

### 6. Blocks, Merkle tree and proof of work

- The **Merkle root** summarises a block's transactions. Each leaf is `SHA-256(0x00 ‖ message ‖ signature)` and each parent is `SHA-256(0x01 ‖ left ‖ right)` (the prefixes keep a leaf from being mistaken for an inner node, as in RFC 6962). If a level has an odd number of nodes, the last one is carried up unchanged, not duplicated, so `[t1, t2, t3]` and `[t1, t2, t3, t3]` have different roots.
- The **block hash** is `SHA-256` of the header `{timestamp, previousHash, merkleRoot, nonce}`.
- **Mining** increments the nonce until the hash starts with `difficulty` zeros. The expected number of attempts is `16^difficulty`.
- **`isChainValid()`** goes through all blocks and checks: stored hash equals recomputed hash, proof of work, link to the previous block, Merkle root, and every transaction (address and signature).

Tampering with a transaction therefore breaks the signature, the Merkle root or the block hash, and fixing those would force redoing the proof of work of that block and all the blocks after it.

## Tests

```bash
npm run test:run
```

123 tests with [Vitest](https://vitest.dev/):

- **`ecdsa.test.ts` (15):** private key bounds (0, 1, n-1, n), `n·G` is the point at infinity, valid signatures verify, and rejection of a modified message, a modified signature, `r = 0`, `s = n` and a wrong public key.
- **`eddsa.test.ts` (24):** the base point is on the curve, `L·B` is the identity, point encode/decode round trip and invalid encodings, key derivation (seed length, determinism), each step of the signature formula (`r`, `R`, `k`, `S` and their ranges), and sign / verify with a modified message.

- **`rfc8032.test.ts` (20):** the official RFC 8032 section 7.1 vectors (TEST 1, 2, 3 and SHA(abc)): public key derived from the secret key, exact signature, and verification, plus rejection of altered signatures.
- **`rfc6979.test.ts` (9):** the nonce vectors of RFC 6979 Appendix A.2.5 ("sample" and "test"), then deterministic ECDSA on secp256k1: same message gives the same signature, different messages give different `r`, signatures verify, and `r` matches the RFC 6979 nonce. The RFC appendix has no secp256k1 vectors, but the nonce derivation only depends on the group order, so the P-256 vectors validate the algorithm.

- **`low_s.test.ts` (5):** `sign` always returns a low `s`, the twin `(r, n - s)` is rejected even though it satisfies the verification equation, and the boundary value is refused.
- **`ladder.test.ts` (26):** the ladder gives the same point as double-and-add for edge scalars (0, 1, 2, n-1, n, n+1, ...), for random scalars, for small scalars, and for a small-order Ed25519 point.
- **`eddsa_hardening.test.ts` (7):** public keys of order 1, 2 and 4 are rejected, honest signatures still verify, a modified message or `S`, or `S ≥ L`, is rejected.
- **`merkle.test.ts` (6):** roots match an independent computation for 1 to 4 transactions, the duplicated-leaf case now gives a different root, order matters, leaf and node hashes are separated.
- **`replay.test.ts` (11):** nonces grow per sender, a replay is refused while pending and after mining (ECDSA and EdDSA senders), skipped or old nonces are refused, a forged nonce breaks the signature, a block that replays a transaction makes `isChainValid()` fail, and a fresh chain is valid.

I also checked that each of these tests fails when the matching protection is removed from the code.

## Limitations

This project favours readability over speed and hardening. Known limits:

- **Slow on purpose.** Points use affine coordinates, so every addition needs a modular inversion (two for Ed25519). One scalar multiplication takes roughly 10 ms on secp256k1 and 20 ms on Ed25519 on the machine I measured, orders of magnitude slower than a library such as OpenSSL. Because of the extra inversion, Ed25519 is the slower of the two here, the opposite of what production libraries show. The ladder adds about 30% on top.
- **Not truly constant-time.** The ladder removes the dependence on the number of 1 bits (measured above), but JavaScript `BigInt` multiplication and our Euclid-based `modInverse` still take a time that depends on the values, and the choice between the two ladder branches is an ordinary `if`. Real constant-time code needs a different language or a dedicated library. Verification uses the fast double-and-add, which is fine because it only handles public data.
- **Deterministic nonces and faults.** RFC 6979 and EdDSA nonces cannot be reused by accident, but identical (key, message) pairs always give identical signatures, which is what fault-injection attacks on deterministic signatures exploit. Nothing here defends against that.
- **Small-order `R` is not refused.** EdDSA verification refuses small-order public keys, but a small-order `R` is still allowed by the cofactored equation, as in RFC 8032.
- **Simplified blockchain.** One node in memory, no network, no balances or double-spend checks, no persistence, fixed difficulty, amounts stored as JavaScript numbers, no check on timestamps or on the number of transactions per block when validating. `getNextNonce` scans the chain, which is fine here but linear in its length.
- **Merkle tree with no inclusion proofs.** The structure allows them (`log₂ N` hashes per proof), but the code does not provide them.

## References

- [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 6979: Deterministic Usage of DSA and ECDSA](https://www.rfc-editor.org/rfc/rfc6979)
- [SEC 2: Recommended Elliptic Curve Domain Parameters](https://www.secg.org/sec2-v2.pdf) (secp256k1)
- D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang, *High-speed high-security signatures*, 2012 (Ed25519)
- S. Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System*, 2008

