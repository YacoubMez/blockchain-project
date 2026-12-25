import { describe, it, expect } from "vitest";
import * as nodeCrypto from "node:crypto";

import {
    generatePrivateKey,
    generatePublicKey,
    sign as ecdsaSign,
    verify as ecdsaVerify,
    encodeSignature_ECDSA
} from "../src/crypto/ecdsa";

import {
    deriveSecretKey,
    generatePublicKey as eddsaPublicKey,
    sign as eddsaSign,
    verify as eddsaVerify,
    encodeSignature_EDDSA
} from "../src/crypto/eddsa";

import { pointNegate } from "../src/curves/secp256k1";
import { base_G, order } from "../src/curves/secp256k1_parameter";
import { encodePublicKeyPoint_ECDSA } from "../src/curves/shared_utility";

// Validation croisée avec OpenSSL (via node:crypto), utilisé comme bibliothèque de référence.

const b64u = (b: Buffer): string => b.toString("base64url");
const to32 = (x: bigint): Buffer => Buffer.from(x.toString(16).padStart(64, "0"), "hex");
const randomMessage = (): string =>
    nodeCrypto.randomBytes(1 + Math.floor(Math.random() * 200)).toString("hex");

const TRIALS = 20;

// ---------------------------------------------------------------------------
// secp256k1 / ECDSA
// ---------------------------------------------------------------------------

function opensslSecpPublic(pub65: Buffer): nodeCrypto.KeyObject {
    return nodeCrypto.createPublicKey({
        key: {
            kty: "EC",
            crv: "secp256k1",
            x: b64u(pub65.subarray(1, 33)),
            y: b64u(pub65.subarray(33, 65))
        },
        format: "jwk"
    });
}

function opensslSecpPrivate(d: bigint, pub65: Buffer): nodeCrypto.KeyObject {
    return nodeCrypto.createPrivateKey({
        key: {
            kty: "EC",
            crv: "secp256k1",
            d: b64u(to32(d)),
            x: b64u(pub65.subarray(1, 33)),
            y: b64u(pub65.subarray(33, 65))
        },
        format: "jwk"
    });
}

describe("secp256k1 against OpenSSL", () => {

    it("(n-1)G is the opposite of G", () => {
        const minusG = generatePublicKey(order - 1n);

        expect(minusG).toEqual(pointNegate(base_G));
    });

    it("derives the same public key as OpenSSL (ECDH) for random private keys", () => {
        for (let i = 0; i < TRIALS; i++) {
            const d = generatePrivateKey();

            const ecdh = nodeCrypto.createECDH("secp256k1");
            ecdh.setPrivateKey(to32(d));

            const reference = ecdh.getPublicKey();
            const ours = encodePublicKeyPoint_ECDSA(generatePublicKey(d));

            expect(ours.equals(reference)).toBe(true);
        }
    });

    it("signatures produced by the project are accepted by OpenSSL", () => {
        for (let i = 0; i < TRIALS; i++) {
            const d = generatePrivateKey();
            const pub = encodePublicKeyPoint_ECDSA(generatePublicKey(d));
            const message = randomMessage();

            const { r, s } = ecdsaSign(message, d);
            const signature = encodeSignature_ECDSA(r, s);

            const accepted = nodeCrypto.verify(
                "sha256",
                Buffer.from(message, "utf8"),
                { key: opensslSecpPublic(pub), dsaEncoding: "ieee-p1363" },
                signature
            );

            expect(accepted).toBe(true);
        }
    });

    // OpenSSL ne normalise pas s : une signature sur deux a s > n/2. Le projet applique la règle
    // low-s, comme Bitcoin : il refuse ces signatures telles quelles, et accepte leur forme normalisée.
    const normalise = (signature: Buffer): Buffer => {
        const s = BigInt("0x" + signature.subarray(32).toString("hex"));

        return s > order / 2n
            ? Buffer.concat([signature.subarray(0, 32), to32(order - s)])
            : signature;
    };

    it("signatures produced by OpenSSL are accepted by the project once s is normalised (low-s)", () => {
        for (let i = 0; i < TRIALS; i++) {
            const d = generatePrivateKey();
            const pub = encodePublicKeyPoint_ECDSA(generatePublicKey(d));
            const message = randomMessage();

            const signature = nodeCrypto.sign(
                "sha256",
                Buffer.from(message, "utf8"),
                { key: opensslSecpPrivate(d, pub), dsaEncoding: "ieee-p1363" }
            );

            expect(ecdsaVerify(message, normalise(signature), pub)).toBe(true);
        }
    });

    it("an OpenSSL signature with a high s is valid for OpenSSL but refused by the project", () => {
        const d = generatePrivateKey();
        const pub = encodePublicKeyPoint_ECDSA(generatePublicKey(d));
        const privateKey = opensslSecpPrivate(d, pub);
        let tested = 0;

        for (let i = 0; i < 200 && tested < 5; i++) {
            const message = randomMessage();
            const signature = nodeCrypto.sign("sha256", Buffer.from(message, "utf8"), { key: privateKey, dsaEncoding: "ieee-p1363" });

            if (BigInt("0x" + signature.subarray(32).toString("hex")) <= order / 2n) continue;

            tested++;
            expect(
                nodeCrypto.verify("sha256", Buffer.from(message, "utf8"), { key: opensslSecpPublic(pub), dsaEncoding: "ieee-p1363" }, signature)
            ).toBe(true);
            expect(ecdsaVerify(message, signature, pub)).toBe(false);
            expect(ecdsaVerify(message, normalise(signature), pub)).toBe(true);
        }

        expect(tested).toBe(5);
    });

    it("both implementations reject a signature on a modified message", () => {
        const d = generatePrivateKey();
        const pub = encodePublicKeyPoint_ECDSA(generatePublicKey(d));
        const { r, s } = ecdsaSign("message A", d);
        const signature = encodeSignature_ECDSA(r, s);

        expect(ecdsaVerify("message B", signature, pub)).toBe(false);
        expect(
            nodeCrypto.verify(
                "sha256",
                Buffer.from("message B"),
                { key: opensslSecpPublic(pub), dsaEncoding: "ieee-p1363" },
                signature
            )
        ).toBe(false);
    });

});

// ---------------------------------------------------------------------------
// Ed25519 / EdDSA
// ---------------------------------------------------------------------------

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function opensslEdPrivate(seed: Buffer): nodeCrypto.KeyObject {
    return nodeCrypto.createPrivateKey({
        key: Buffer.concat([PKCS8_PREFIX, seed]),
        format: "der",
        type: "pkcs8"
    });
}

function opensslEdPublicRaw(privateKey: nodeCrypto.KeyObject): Buffer {
    const der = nodeCrypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }) as Buffer;

    return der.subarray(der.length - 32);
}

function opensslEdPublic(raw: Buffer): nodeCrypto.KeyObject {
    return nodeCrypto.createPublicKey({
        key: Buffer.concat([SPKI_PREFIX, raw]),
        format: "der",
        type: "spki"
    });
}

describe("Ed25519 against OpenSSL", () => {

    it("derives the same public key as OpenSSL for random seeds", () => {
        for (let i = 0; i < TRIALS; i++) {
            const seed = nodeCrypto.randomBytes(32);
            const ours = eddsaPublicKey(deriveSecretKey(seed).scalar);
            const reference = opensslEdPublicRaw(opensslEdPrivate(seed));

            expect(ours.equals(reference)).toBe(true);
        }
    });

    it("produces signatures that are byte-for-byte identical to OpenSSL's", () => {
        for (let i = 0; i < TRIALS; i++) {
            const seed = nodeCrypto.randomBytes(32);
            const message = nodeCrypto.randomBytes(Math.floor(Math.random() * 300));

            const { encodedR, S } = eddsaSign(seed, message);
            const ours = encodeSignature_EDDSA(encodedR, S);
            const reference = nodeCrypto.sign(null, message, opensslEdPrivate(seed));

            expect(ours.equals(reference)).toBe(true);
        }
    });

    it("accepts signatures produced by OpenSSL", () => {
        for (let i = 0; i < TRIALS; i++) {
            const seed = nodeCrypto.randomBytes(32);
            const message = nodeCrypto.randomBytes(Math.floor(Math.random() * 300));
            const privateKey = opensslEdPrivate(seed);

            const signature = nodeCrypto.sign(null, message, privateKey);

            expect(eddsaVerify(opensslEdPublicRaw(privateKey), message, signature)).toBe(true);
        }
    });

    it("produces signatures that OpenSSL accepts", () => {
        const seed = nodeCrypto.randomBytes(32);
        const publicKey = eddsaPublicKey(deriveSecretKey(seed).scalar);
        const message = Buffer.from("Alice paie 10 DA a Bob");

        const { encodedR, S } = eddsaSign(seed, message);

        expect(
            nodeCrypto.verify(null, message, opensslEdPublic(publicKey), encodeSignature_EDDSA(encodedR, S))
        ).toBe(true);
    });

});

describe("Ed25519: small-order public key (identity)", () => {

    it("OpenSSL accepts the signature R = identity, S = 0 for any message, the project refuses it", () => {
        const identity = Buffer.from("01" + "00".repeat(31), "hex");
        const signature = Buffer.concat([identity, Buffer.alloc(32)]);
        const message = Buffer.from("n'importe quel message");

        const opensslAccepts = nodeCrypto.verify(null, message, opensslEdPublic(identity), signature);

        expect(opensslAccepts).toBe(true);
        expect(eddsaVerify(identity, message, signature)).toBe(false);
    });

});
