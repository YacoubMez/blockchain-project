import { performance } from "node:perf_hooks";
import * as os from "node:os";
import * as nodeCrypto from "node:crypto";
import { writeFileSync } from "node:fs";

import { scalarMultiply as secpMul, scalarMultiplyLadder as secpLadder, pointAdd as secpAdd } from "../src/curves/secp256k1";
import { scalarMultiply as edMul, scalarMultiplyLadder as edLadder, pointAdd as edAdd } from "../src/curves/ed25519";
import { base_G, order, p as secpP } from "../src/curves/secp256k1_parameter";
import { base_B, L, p as edP } from "../src/curves/ed25519_parameter";
import { modInverse, modPow } from "../src/math/modular";
import { generateNonceRFC6979 } from "../src/crypto/rfc6979";
import * as ecdsa from "../src/crypto/ecdsa";
import * as eddsa from "../src/crypto/eddsa";
import { encodePublicKeyPoint_ECDSA } from "../src/curves/shared_utility";
import { Block } from "../src/blockchain/block";
import { Chain } from "../src/blockchain/chain";
import { Transaction } from "../src/blockchain/transaction";
import { createWallet } from "../src/blockchain/wallet";
import { createECDSAProvider } from "../src/blockchain/ecdsa_provider";
import { createEdDSAProvider } from "../src/blockchain/eddsa_provider";

// Banc d'essai : mesures de performance du projet et de la référence OpenSSL.
// Usage : npx vite-node bench/benchmark.ts   (écrit bench/results.json)
// Durée : quelques minutes (la preuve de travail de difficulté 5 est la partie la plus longue).

const print = console.log.bind(console);
const results: Record<string, unknown> = {};

// --- utilitaires ------------------------------------------------------------

function measure(fn: (i: number) => void, n: number, warmup = 5): number[] {
    for (let i = 0; i < warmup; i++) fn(i);

    const out: number[] = [];

    for (let i = 0; i < n; i++) {
        const t0 = performance.now();
        fn(i);
        out.push(performance.now() - t0);
    }

    return out;
}

function stats(samples: number[]) {
    const s = [...samples].sort((a, b) => a - b);
    const n = s.length;
    const mean = s.reduce((a, b) => a + b, 0) / n;
    const median = n % 2 ? s[(n - 1) / 2]! : (s[n / 2 - 1]! + s[n / 2]!) / 2;
    const std = Math.sqrt(s.reduce((a, b) => a + (b - mean) ** 2, 0) / Math.max(1, n - 1));

    return { n, mean, median, std, min: s[0]!, p95: s[Math.min(n - 1, Math.floor(0.95 * n))]!, max: s[n - 1]! };
}

const randomBelow = (m: bigint): bigint =>
    (BigInt("0x" + nodeCrypto.randomBytes(40).toString("hex")) % (m - 1n)) + 1n;

function silently<T>(fn: () => T): T {
    const saved = console.log;
    console.log = () => {};

    try {
        return fn();
    } finally {
        console.log = saved;
    }
}

// --- 0. environnement -------------------------------------------------------

results.environment = {
    node: process.version,
    openssl: process.versions.openssl,
    cpu: os.cpus()[0]?.model,
    cpuCount: os.cpus().length,
    platform: `${os.platform()} ${os.arch()}`
};
print("environment", results.environment);

// --- 1. opérations élémentaires ---------------------------------------------

{
    const N = 400;
    const invArgs = Array.from({ length: N }, () => randomBelow(secpP));
    const P1 = secpMul(randomBelow(order), base_G)!;
    const P2 = secpMul(randomBelow(order), base_G)!;
    const E1 = edMul(randomBelow(L), base_B)!;
    const E2 = edMul(randomBelow(L), base_B)!;
    const exponent = (edP + 3n) / 8n;
    const powArgs = Array.from({ length: 100 }, () => randomBelow(edP));
    const k1 = Array.from({ length: 40 }, () => randomBelow(order));
    const k2 = Array.from({ length: 40 }, () => randomBelow(L));

    const micro = {
        secp_modInverse_us: stats(measure(i => modInverse(invArgs[i % N]!, secpP), N).map(x => x * 1000)),
        secp_modPow_252bit_ms: stats(measure(i => modPow(powArgs[i % 100]!, exponent, edP), 100)),
        secp_pointAdd_us: stats(measure(() => secpAdd(P1, P2), N).map(x => x * 1000)),
        secp_pointDouble_us: stats(measure(() => secpAdd(P1, P1), N).map(x => x * 1000)),
        ed_pointAdd_us: stats(measure(() => edAdd(E1, E2), N).map(x => x * 1000)),
        secp_scalarMul_ms: stats(measure(i => secpMul(k1[i % 40]!, base_G), 40)),
        secp_ladder_ms: stats(measure(i => secpLadder(k1[i % 40]!, base_G), 40)),
        ed_scalarMul_ms: stats(measure(i => edMul(k2[i % 40]!, base_B), 40)),
        ed_ladder_ms: stats(measure(i => edLadder(k2[i % 40]!, base_B), 40)),
        rfc6979_nonce_us: stats(measure(i => generateNonceRFC6979(order, k1[i % 40]!, nodeCrypto.randomBytes(32)), 400).map(x => x * 1000))
    };

    results.micro = micro;

    for (const [name, v] of Object.entries(micro)) {
        print(name, "median", v.median.toFixed(3), "mean", v.mean.toFixed(3));
    }
}

// --- 2. schémas de signature : implémentation du projet ---------------------

const message = JSON.stringify({
    from: "a".repeat(64),
    to: "b".repeat(64),
    amount: 5,
    timestamp: 1765000000000,
    nonce: 0,
    algorithm: "ECDSA",
    publicKey: "04" + "c".repeat(128)
});

{
    const N = 60;

    // ECDSA
    const ecdsaPrivate = Array.from({ length: N + 5 }, () => ecdsa.generatePrivateKey());
    const ecdsaPublic = ecdsaPrivate.map(d => encodePublicKeyPoint_ECDSA(ecdsa.generatePublicKey(d)));
    const ecdsaSignatures = ecdsaPrivate.map(d => {
        const { r, s } = ecdsa.sign(message, d);
        return ecdsa.encodeSignature_ECDSA(r, s);
    });

    const ecdsaKeygen = measure(() => {
        const d = ecdsa.generatePrivateKey();
        encodePublicKeyPoint_ECDSA(ecdsa.generatePublicKey(d));
    }, N);
    const ecdsaSign = measure(i => ecdsa.sign(message, ecdsaPrivate[i % ecdsaPrivate.length]!), N);
    const ecdsaVerify = measure(i => {
        const j = i % ecdsaPrivate.length;
        if (!ecdsa.verify(message, ecdsaSignatures[j]!, ecdsaPublic[j]!)) throw new Error("ECDSA verify failed");
    }, N);

    // EdDSA
    const seeds = Array.from({ length: N + 5 }, () => nodeCrypto.randomBytes(32));
    const edPublic = seeds.map(seed => eddsa.generatePublicKey(eddsa.deriveSecretKey(seed).scalar));
    const edMessage = Buffer.from(message, "utf8");
    const edSignatures = seeds.map(seed => {
        const { encodedR, S } = eddsa.sign(seed, edMessage);
        return eddsa.encodeSignature_EDDSA(encodedR, S);
    });

    const edKeygen = measure(() => {
        const seed = nodeCrypto.randomBytes(32);
        eddsa.generatePublicKey(eddsa.deriveSecretKey(seed).scalar);
    }, N);
    const edSign = measure(i => eddsa.sign(seeds[i % seeds.length]!, edMessage), N);
    const edVerify = measure(i => {
        const j = i % seeds.length;
        if (!eddsa.verify(edPublic[j]!, edMessage, edSignatures[j]!)) throw new Error("EdDSA verify failed");
    }, N);

    results.project = {
        ECDSA: { keygen: stats(ecdsaKeygen), sign: stats(ecdsaSign), verify: stats(ecdsaVerify) },
        EdDSA: { keygen: stats(edKeygen), sign: stats(edSign), verify: stats(edVerify) }
    };

    for (const [scheme, ops] of Object.entries(results.project as Record<string, Record<string, ReturnType<typeof stats>>>)) {
        for (const [op, v] of Object.entries(ops)) {
            print(`project ${scheme} ${op}: median ${v.median.toFixed(2)} ms, mean ${v.mean.toFixed(2)} ms, std ${v.std.toFixed(2)}`);
        }
    }
}

// --- 3. référence : OpenSSL via node:crypto ---------------------------------

{
    const N = 2000;
    const msg = Buffer.from(message, "utf8");

    const ecPairs = Array.from({ length: 50 }, () => nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" }));
    const ecSigs = ecPairs.map(k => nodeCrypto.sign("sha256", msg, { key: k.privateKey, dsaEncoding: "ieee-p1363" }));

    const edPairs = Array.from({ length: 50 }, () => nodeCrypto.generateKeyPairSync("ed25519"));
    const edSigs = edPairs.map(k => nodeCrypto.sign(null, msg, k.privateKey));

    const ecKeygen = measure(() => nodeCrypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" }), 300);
    const ecSign = measure(i => nodeCrypto.sign("sha256", msg, { key: ecPairs[i % 50]!.privateKey, dsaEncoding: "ieee-p1363" }), N);
    const ecVerify = measure(i => {
        if (!nodeCrypto.verify("sha256", msg, { key: ecPairs[i % 50]!.publicKey, dsaEncoding: "ieee-p1363" }, ecSigs[i % 50]!)) throw new Error("fail");
    }, N);

    const edKeygen = measure(() => nodeCrypto.generateKeyPairSync("ed25519"), 300);
    const edSign = measure(i => nodeCrypto.sign(null, msg, edPairs[i % 50]!.privateKey), N);
    const edVerify = measure(i => {
        if (!nodeCrypto.verify(null, msg, edPairs[i % 50]!.publicKey, edSigs[i % 50]!)) throw new Error("fail");
    }, N);

    results.openssl = {
        ECDSA: { keygen: stats(ecKeygen), sign: stats(ecSign), verify: stats(ecVerify) },
        EdDSA: { keygen: stats(edKeygen), sign: stats(edSign), verify: stats(edVerify) }
    };

    for (const [scheme, ops] of Object.entries(results.openssl as Record<string, Record<string, ReturnType<typeof stats>>>)) {
        for (const [op, v] of Object.entries(ops)) {
            print(`openssl ${scheme} ${op}: median ${(v.median * 1000).toFixed(1)} us, mean ${(v.mean * 1000).toFixed(1)} us`);
        }
    }
}

// --- 4. tailles -------------------------------------------------------------

{
    const ecdsaProvider = createECDSAProvider();
    const eddsaProvider = createEdDSAProvider();
    const wallets = { ECDSA: createWallet(ecdsaProvider), EdDSA: createWallet(eddsaProvider) };
    const other = createWallet(eddsaProvider);

    const sizes: Record<string, Record<string, number>> = {};

    for (const [scheme, wallet] of Object.entries(wallets)) {
        const tx = silently(() => new Transaction(wallet, other.address, 5, 0));

        sizes[scheme] = {
            publicKeyBytes: wallet.publicKey.length,
            signatureBytes: tx.signature.length,
            signedMessageBytes: Buffer.byteLength(tx.getMessage(), "utf8"),
            transactionBytes: Buffer.byteLength(tx.getMessage(), "utf8") + tx.signature.length
        };
    }

    results.sizes = sizes;
    print("sizes", sizes);
}

// --- 5. preuve de travail ---------------------------------------------------

{
    const probe = new Block([], "0".repeat(64));
    const H = 200000;
    const t0 = performance.now();

    for (let i = 0; i < H; i++) {
        probe.nonce = i;
        probe.calculateHash();
    }

    const hashrate = H / ((performance.now() - t0) / 1000);

    const plan: Array<[number, number]> = [[1, 2000], [2, 2000], [3, 600], [4, 150], [5, 30]];
    const mining: Array<Record<string, number>> = [];

    for (const [difficulty, reps] of plan) {
        const times: number[] = [];
        const nonces: number[] = [];

        for (let i = 0; i < reps; i++) {
            // previousHash aléatoire : deux blocs créés dans la même milliseconde auraient
            // sinon le même en-tête et trouveraient le même nonce (échantillon biaisé).
            const block = new Block([], nodeCrypto.randomBytes(32).toString("hex"));
            const t = performance.now();
            block.mine(difficulty);
            times.push(performance.now() - t);
            nonces.push(block.nonce);
        }

        const s = stats(times);
        const meanNonce = nonces.reduce((a, b) => a + b, 0) / nonces.length;

        mining.push({
            difficulty,
            reps,
            meanMs: s.mean,
            medianMs: s.median,
            meanNonce,
            expectedHashes: 16 ** difficulty,
            expectedMs: (16 ** difficulty / hashrate) * 1000
        });

        print(`mining d=${difficulty}: mean ${s.mean.toFixed(1)} ms, mean nonce ${meanNonce.toFixed(0)} (expected ${16 ** difficulty}), reps ${reps}`);
    }

    results.mining = { hashratePerSecond: hashrate, rows: mining };
    print("hashrate", Math.round(hashrate), "H/s");
}

// --- 6. validation de chaîne ------------------------------------------------

{
    function buildChain(kind: "ECDSA" | "EdDSA" | "mixed", blocks: number): Chain {
        const ecdsaProvider = createECDSAProvider();
        const eddsaProvider = createEdDSAProvider();
        const chain = new Chain([ecdsaProvider, eddsaProvider], 1);

        const first = createWallet(kind === "EdDSA" ? eddsaProvider : ecdsaProvider);
        const second = createWallet(kind === "ECDSA" ? ecdsaProvider : eddsaProvider);

        silently(() => {
            for (let b = 0; b < blocks; b++) {
                for (let i = 0; i < 3; i++) {
                    const sender = i % 2 === 0 ? first : second;
                    const receiver = i % 2 === 0 ? second : first;
                    chain.addTransaction(new Transaction(sender, receiver.address, 1 + i, chain.getNextNonce(sender.address)));
                }

                chain.minePendingTransactions();
            }
        });

        return chain;
    }

    const blocks = 4;
    const rows: Array<Record<string, number | string>> = [];

    for (const kind of ["ECDSA", "EdDSA", "mixed"] as const) {
        const chain = buildChain(kind, blocks);
        const times = measure(() => {
            if (!chain.isChainValid()) throw new Error("chain invalid");
        }, 8, 1);
        const s = stats(times);
        const txCount = blocks * 3;

        rows.push({
            kind,
            blocks,
            transactions: txCount,
            validationMedianMs: s.median,
            validationMeanMs: s.mean,
            perTransactionMs: s.median / txCount,
            transactionsPerSecond: txCount / (s.median / 1000),
            blocksPerSecond: blocks / (s.median / 1000)
        });

        print(`chain ${kind}: ${txCount} tx validated in median ${s.median.toFixed(1)} ms -> ${(txCount / (s.median / 1000)).toFixed(1)} tx/s`);
    }

    results.chainValidation = rows;
}

writeFileSync(
    "bench/results.json",
    JSON.stringify(results, (_key, value) => (typeof value === "bigint" ? value.toString() : value), 2)
);

print("done -> bench/results.json");
