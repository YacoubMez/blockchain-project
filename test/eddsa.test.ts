
import { describe, it, expect } from "vitest";

import {
    scalarMultiply,
    isOnCurve,
} from "../src/curves/ed25519";

import {
    base_B,
    IDENTITY,
    L,
    p
} from "../src/curves/ed25519_parameter";

import {
    deriveSecretKey,
    encodeSignature_EDDSA,
    generateChallenge,
    generateNonce,
    generatePublicKey,
    generateR,
    generateS,
    sign,
    verify
} from "../src/crypto/eddsa";
import { decodePoint_EDDSA, encodePoint_EDDSA } from "../src/curves/shared_utility";
import { toLittleEndian } from "../src/curves/shared_utility";
import { randomBytes } from "node:crypto";



/*function toLittleEndian(value: bigint, length: number): Buffer {
    const result = Buffer.alloc(length);

    for (let i = 0; i < length; i++) {
        result[i] = Number(value & 0xffn);
        value >>= 8n;
    }

    return result;
}*/


describe("Ed25519 curve tests", () => {

    it("should verify that the base point is on the curve", () => {
        expect(isOnCurve(base_B)).toBe(true);
    });

    it("should verify that L * B is the identity point", () => {
        const result = scalarMultiply(L, base_B);

        expect(result).toEqual(IDENTITY);
    });

    it("should verify that multiplying by zero gives identity", () => {
        const result = scalarMultiply(0n, base_B);

        expect(result).toEqual(IDENTITY);
    });

    it("should reject a negative scalar", () => {
        expect(() => scalarMultiply(-1n, base_B)).toThrow();
    });

    it("should encode and decode the base point correctly", () => {
        const encoded = encodePoint_EDDSA(base_B);
        const decoded = decodePoint_EDDSA(encoded);

        expect(decoded).toEqual(base_B);
    });

    it("should reject an encoded point with invalid length", () => {
        expect(() => decodePoint_EDDSA(Buffer.alloc(31))).toThrow();
        expect(() => decodePoint_EDDSA(Buffer.alloc(33))).toThrow();
    });

    it("should reject an invalid y coordinate", () => {
        const invalidPoint = toLittleEndian(p, 32);

        expect(() => decodePoint_EDDSA(invalidPoint)).toThrow();
    });

});



describe("Ed25519 key derivation tests", () => {

    it("should derive a secret key from a 32-byte seed", () => {
        const seed = Buffer.alloc(32, 1);

        const result = deriveSecretKey(seed);

        expect(result.scalar).toBeGreaterThan(0n);
        expect(result.prefix.length).toBe(32);
    });

    it("should reject a seed of 31 bytes", () => {
        const seed = Buffer.alloc(31);

        expect(() => deriveSecretKey(seed)).toThrow();
    });

    it("should reject a seed of 33 bytes", () => {
        const seed = Buffer.alloc(33);

        expect(() => deriveSecretKey(seed)).toThrow();
    });

    it("should derive the same scalar from the same seed", () => {
        const seed = Buffer.alloc(32, 5);

        const key1 = deriveSecretKey(seed);
        const key2 = deriveSecretKey(seed);

        expect(key1.scalar).toBe(key2.scalar);
        expect(key1.prefix.equals(key2.prefix)).toBe(true);
    });

    it("should generate the same public key from the same seed", () => {
        const seed = Buffer.alloc(32, 7);

        const { scalar } = deriveSecretKey(seed);

        const publicKey1 = generatePublicKey(scalar);
        const publicKey2 = generatePublicKey(scalar);

        expect(publicKey1.equals(publicKey2)).toBe(true);
    });

    it("should generate different public keys from different seeds", () => {
        const seed1 = Buffer.alloc(32, 1);
        const seed2 = Buffer.alloc(32, 2);

        const key1 = deriveSecretKey(seed1);
        const key2 = deriveSecretKey(seed2);

        const publicKey1 = generatePublicKey(key1.scalar);
        const publicKey2 = generatePublicKey(key2.scalar);

        expect(publicKey1.equals(publicKey2)).toBe(false);
    });

});


describe("Ed25519 signature formula tests", () => {

    it("should generate a deterministic nonce", () => {
        const seed = Buffer.alloc(32, 1);
        const message = Buffer.from("Hello from za3im");

        const { prefix } = deriveSecretKey(seed);

        const r1 = generateNonce(prefix, message);
        const r2 = generateNonce(prefix, message);

        expect(r1).toBe(r2);
        expect(r1).toBeGreaterThanOrEqual(0n);
        expect(r1).toBeLessThan(L);
    });

    it("should generate a nonce dependent on the message", () => {
        const seed = Buffer.alloc(32, 1);
        const { prefix } = deriveSecretKey(seed);

        const r1 = generateNonce(prefix, Buffer.from("Message A"));
        const r2 = generateNonce(prefix, Buffer.from("Message B"));

        expect(r1).not.toBe(r2);
    });

    it("should generate R = rB", () => {
        const r = 12345n;

        const result = generateR(r);
        const expected = scalarMultiply(r, base_B);

        expect(result).toEqual(expected);
    });

    it("should generate a challenge in the valid range", () => {
        const encodedR = encodePoint_EDDSA(base_B);
        const encodedA = encodePoint_EDDSA(base_B);
        const message = Buffer.from("Hello");

        const k = generateChallenge(encodedR, encodedA, message);

        expect(k).toBeGreaterThanOrEqual(0n);
        expect(k).toBeLessThan(L);
    });

    it("should calculate S = (r + k*a) mod L", () => {
        
        const r = 10n;
        const k = 20n;
        const a = 30n;

        const S = generateS(r, k, a);

        expect(S).toBe(610n);
    });

    it("should keep S inside the valid range", () => {
        const S = generateS(L - 1n, 2n, 5n);

        expect(S).toBeGreaterThanOrEqual(0n);
        expect(S).toBeLessThan(L);
    });

});



describe("Ed25519 signature tests", () => {

    const seed = Buffer.alloc(32, 10);
    const message = Buffer.from("Hello from za3im");

    const { scalar } = deriveSecretKey(seed);
    const publicKey = generatePublicKey(scalar);

    it("should generate a valid R and S", () => {
        const { encodedR, S } = sign(seed, message);

        expect(encodedR.length).toBe(32);

        const R = decodePoint_EDDSA(encodedR);
        expect(isOnCurve(R)).toBe(true);

        expect(S).toBeGreaterThanOrEqual(0n);
        expect(S).toBeLessThan(L);
    });

    it("should verify a valid signature", () => {
        const { encodedR, S } = sign(seed, message);
        const signature = encodeSignature_EDDSA(encodedR, S);

        expect(verify(publicKey, message, signature)).toBe(true);
    });

    it("should produce the same R and S for the same message", () => {
        const signature1 = sign(seed, message);
        const signature2 = sign(seed, message);

        expect(signature1.encodedR.equals(signature2.encodedR)).toBe(true);
        expect(signature1.S).toBe(signature2.S);
    });

    it("should produce different signatures for different messages", () => {
        const signature1 = sign(seed, Buffer.from("Message A"));
        const signature2 = sign(seed, Buffer.from("Message B"));

        expect(
            signature1.encodedR.equals(signature2.encodedR) &&
            signature1.S === signature2.S
        ).toBe(false);
    });

    it("should reject a modified message", () => {
        const { encodedR, S } = sign(seed, message);
        const signature = encodeSignature_EDDSA(encodedR, S);

        expect(
            verify(publicKey, Buffer.from("Modified message"), signature)
        ).toBe(false);
    });

});


const zeroSig = (encodedR: Buffer): Buffer => Buffer.concat([encodedR, Buffer.alloc(32)]);

describe("Ed25519 verification: small-order public keys", () => {
    const message = Buffer.from("any message at all");

    const identity = toLittleEndian(1n, 32);                   // (0, 1), order 1
    const orderTwo = toLittleEndian(p - 1n, 32);               // (0, -1), order 2
    const orderFourA = Buffer.alloc(32);                       // y = 0, x = +sqrt(-1), order 4
    const orderFourB = Buffer.from(orderFourA);
    orderFourB[31]! |= 0x80;                                   // y = 0, other sign of x

    const cases: [string, Buffer][] = [
        ["identity (order 1)", identity],
        ["(0, -1) (order 2)", orderTwo],
        ["y = 0, x even (order 4)", orderFourA],
        ["y = 0, x odd (order 4)", orderFourB]
    ];

    for (const [name, A] of cases) {
        it(`rejects ${name} as public key, with R = identity and S = 0`, () => {
            expect(verify(A, message, zeroSig(identity))).toBe(false);
        });
    }
});

describe("Ed25519 verification with the cofactored equation", () => {
    it("still accepts honest signatures", () => {
        for (let i = 0; i < 5; i++) {
            const seed = randomBytes(32);
            const { scalar } = deriveSecretKey(seed);
            const A = generatePublicKey(scalar);
            const m = Buffer.from("message " + i);
            const { encodedR, S } = sign(seed, m);

            expect(verify(A, m, encodeSignature_EDDSA(encodedR, S))).toBe(true);
        }
    });

    it("still rejects a modified message and a modified S", () => {
        const seed = randomBytes(32);
        const { scalar } = deriveSecretKey(seed);
        const A = generatePublicKey(scalar);
        const m = Buffer.from("original");
        const { encodedR, S } = sign(seed, m);

        expect(verify(A, Buffer.from("altered"), encodeSignature_EDDSA(encodedR, S))).toBe(false);
        expect(verify(A, m, encodeSignature_EDDSA(encodedR, (S + 1n) % L))).toBe(false);
    });

    it("still rejects S >= L", () => {
        const seed = randomBytes(32);
        const { scalar } = deriveSecretKey(seed);
        const A = generatePublicKey(scalar);
        const m = Buffer.from("original");
        const { encodedR, S } = sign(seed, m);

        expect(verify(A, m, encodeSignature_EDDSA(encodedR, S + L))).toBe(false);
    });
});
