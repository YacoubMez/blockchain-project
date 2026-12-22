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
- Builds **transactions** (sender, receiver, amount, timestamp, public key, signature) that are signed by the sender's wallet.
- Groups transactions into **blocks** with a Merkle root, and links blocks together by hash.
- Mines blocks with a **proof of work** (the block hash must start with a number of zeros).
- Validates the whole chain: hashes, links, Merkle roots, proof of work and every signature.
- Lets an ECDSA user and an EdDSA user exchange transactions in the same network, through a simple interactive command-line interface.

## Quick start

### Requirements

- [Node.js](https://nodejs.org/) 18 or newer (developed and tested with Node 22)
- npm

### Install, build, run

```bash
git clone <url-of-this-repository>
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
| `send <from> <to> <amount>` | Create a signed transaction and put it in the pending pool |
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
│   │   ├── secp256k1.ts             # Weierstrass curve: add, scalar multiply, key generation
│   │   ├── ed25519_parameter.ts     # p, d, base point B, order L, identity
│   │   ├── ed25519.ts               # twisted Edwards curve: add, scalar multiply
│   │   └── shared_utility.ts        # Point type, point encoding/decoding, little-endian helpers
│   ├── crypto/
│   │   ├── ecdsa.ts                 # ECDSA: hash, sign, verify
│   │   ├── rfc6979.ts               # deterministic nonce generation (RFC 6979)
│   │   └── eddsa.ts                 # EdDSA (RFC 8032): key derivation, sign, verify
│   └── blockchain/
│       ├── crypto_provider.ts       # interface shared by both signature schemes
│       ├── ecdsa_provider.ts        # adapter: ECDSA behind the interface
│       ├── eddsa_provider.ts        # adapter: EdDSA behind the interface
│       ├── wallet.ts                # key pair + address
│       ├── transaction.ts           # signed transaction
│       ├── block.ts                 # Merkle root, block hash, proof of work
│       └── chain.ts                 # transaction pool, mining, chain validation
└── test/
    ├── ecdsa.test.ts                # secp256k1 + ECDSA tests (15)
    ├── eddsa.test.ts                # Ed25519 + EdDSA tests (24)
    ├── rfc8032.test.ts              # official RFC 8032 test vectors (20)
    └── rfc6979.test.ts              # RFC 6979 nonce vectors + deterministic ECDSA (9)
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

Both curves implement **scalar multiplication** `k·P` with double-and-add: the scalar is read bit by bit, and the point is doubled at each step and added to the result when the bit is 1. This is what makes public keys: `Q = d·G`. Going back from `Q` to `d` is the discrete logarithm problem, which is what the security rests on.

### 3. ECDSA (`crypto/ecdsa.ts`)

With private key `d`, public key `Q = d·G`, and `z` the SHA-256 hash of the message:

- **Sign:** derive a nonce `k` (deterministic, RFC 6979, see below), compute `R = k·G`, `r = x(R) mod n`, then `s = k⁻¹ (z + r·d) mod n`. The signature is `(r, s)`.
- **Verify:** compute `w = s⁻¹`, `u₁ = z·w`, `u₂ = r·w`, then `X = u₁·G + u₂·Q`. The signature is valid if `x(X) mod n = r`.

Why it works: `u₁·G + u₂·Q = (z + r·d)·s⁻¹·G = k·G = R`.

**The nonce.** `k` must be unique and unpredictable for every signature: if the same `k` is used twice with the same key, the private key can be computed from the two signatures. To avoid depending on a random number generator, `k` is derived with the deterministic construction of RFC 6979 (`crypto/rfc6979.ts`): an HMAC-SHA-256 generator seeded with the private key and the message hash. The same key and message always give the same signature, and different messages give unrelated nonces.

The verifier also rejects bad inputs: wrong lengths, `r` or `s` outside `[1, n-1]`, and public keys that are not on the curve.

### 4. EdDSA (`crypto/eddsa.ts`)

Follows RFC 8032 for Ed25519:

- **Keys:** the private key is a 32-byte seed. `SHA-512(seed)` is split in two halves. The first half is "clamped" (bits cleared and set) to give the secret scalar `a`. The second half is a `prefix` used to derive nonces. The public key is `A = a·B`, encoded on 32 bytes.
- **Sign:** `r = SHA-512(prefix ‖ M) mod L`, `R = r·B`, `k = SHA-512(R ‖ A ‖ M) mod L`, `S = (r + k·a) mod L`. The signature is `R ‖ S` (64 bytes).
- **Verify:** check that `S < L` and that `S·B = R + k·A`.

Unlike ECDSA, the nonce is **deterministic** (derived from the secret prefix and the message), so a bad random number generator cannot make the signer reuse a nonce.

### 5. Wallets and transactions

A **wallet** holds a key pair and exposes an address, which is `SHA-256(algorithm ‖ publicKey)`. A **transaction** contains `from`, `to`, `amount`, `timestamp`, `algorithm` and `publicKey`. The signed message is the JSON of these fields, so changing any of them breaks the signature. The chain checks two things on every transaction: the address matches the public key, and the signature is valid for that key.

The `CryptoProvider` interface (`algorithm`, `generateKeys`, `sign`, `verify`) hides the differences between the two schemes. The chain looks up the right provider from the transaction's `algorithm` field, which is how ECDSA and EdDSA transactions can sit in the same block.

### 6. Blocks, Merkle tree and proof of work

- The **Merkle root** summarises a block's transactions. Each leaf is `SHA-256(message ‖ signature)`; each parent is the hash of its two children; if a level has an odd number of nodes, the last one is duplicated.
- The **block hash** is `SHA-256` of the header `{timestamp, previousHash, merkleRoot, nonce}`.
- **Mining** increments the nonce until the hash starts with `difficulty` zeros. The expected number of attempts is `16^difficulty`.
- **`isChainValid()`** goes through all blocks and checks: stored hash equals recomputed hash, proof of work, link to the previous block, Merkle root, and every transaction (address and signature).

Tampering with a transaction therefore breaks the signature, the Merkle root or the block hash, and fixing those would force redoing the proof of work of that block and all the blocks after it.

## Tests

```bash
npm run test:run
```

68 tests with [Vitest](https://vitest.dev/):

- **`ecdsa.test.ts` (15):** private key bounds (0, 1, n-1, n), `n·G` is the point at infinity, valid signatures verify, and rejection of a modified message, a modified signature, `r = 0`, `s = n` and a wrong public key.
- **`eddsa.test.ts` (24):** the base point is on the curve, `L·B` is the identity, point encode/decode round trip and invalid encodings, key derivation (seed length, determinism), each step of the signature formula (`r`, `R`, `k`, `S` and their ranges), and sign / verify with a modified message.

- **`rfc8032.test.ts` (20):** the official RFC 8032 section 7.1 vectors (TEST 1, 2, 3 and SHA(abc)): public key derived from the secret key, exact signature, and verification, plus rejection of altered signatures.
- **`rfc6979.test.ts` (9):** the nonce vectors of RFC 6979 Appendix A.2.5 ("sample" and "test"), then deterministic ECDSA on secp256k1: same message gives the same signature, different messages give different `r`, signatures verify, and `r` matches the RFC 6979 nonce. The RFC appendix has no secp256k1 vectors, but the nonce derivation only depends on the group order, so the P-256 vectors validate the algorithm.

The tests cover the cryptographic layer. There are not yet any tests for blocks and chains.

## Limitations

This project favours readability over speed and hardening. Known limits:

- **Slow on purpose.** Points use affine coordinates, so every addition needs a modular inversion (two for Ed25519). On a laptop-class CPU, one scalar multiplication takes roughly 10 ms on secp256k1 and 20 ms on Ed25519, which is orders of magnitude slower than a library such as OpenSSL. Because of the extra inversion, Ed25519 is the slower of the two here, the opposite of what production libraries show.
- **Not constant-time.** Double-and-add and JavaScript `BigInt` take a time that depends on the secret scalar, so this code is exposed to timing attacks.
- **Deterministic nonce, but not constant-time.** `k` follows RFC 6979, so nonce reuse cannot come from a faulty random generator. A deterministic nonce does not hide the timing leak above, and identical (key, message) pairs always give identical signatures.
- **No low-`s` rule.** For ECDSA, `(r, s)` and `(r, n - s)` are both valid for the same message (signature malleability).
- **No replay protection.** There is no account nonce, so a valid transaction can be submitted again.
- **EdDSA verification** uses the unmultiplied equation `S·B = R + k·A`, which RFC 8032 allows, but it does not multiply by the cofactor 8.
- **Simplified blockchain.** One node in memory, no network, no balances or double-spend checks, no persistence, fixed difficulty, amounts stored as JavaScript numbers.
- **Merkle tree** duplicates the last node when a level is odd, which means `[t1, t2, t3]` and `[t1, t2, t3, t3]` give the same root (a known quirk shared with early Bitcoin).

## References

- [RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 6979: Deterministic Usage of DSA and ECDSA](https://www.rfc-editor.org/rfc/rfc6979)
- [SEC 2: Recommended Elliptic Curve Domain Parameters](https://www.secg.org/sec2-v2.pdf) (secp256k1)
- D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang, *High-speed high-security signatures*, 2012 (Ed25519)
- S. Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System*, 2008


