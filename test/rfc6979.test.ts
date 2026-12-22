import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";

import { generateNonceRFC6979 } from "../src/crypto/rfc6979";
import { sign, verify, generatePublicKey, generatePrivateKey, encodeSignature_ECDSA } from "../src/crypto/ecdsa";
import { encodePublicKeyPoint_ECDSA } from "../src/curves/shared_utility";
import { base_G, order } from "../src/curves/secp256k1_parameter";
import { scalarMultiply } from "../src/curves/secp256k1";
import { mod } from "../src/math/modular";

const sha256 = (m: string): Buffer => createHash("sha256").update(m).digest();

// RFC 6979, Appendix A.2.5: ECDSA with P-256 and SHA-256.
// The appendix has no secp256k1 vectors, but the nonce derivation only depends
// on the group order q, so these vectors validate the algorithm itself.
describe("RFC 6979 A.2.5 nonce vectors (P-256, SHA-256)", () => {
    const q = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    const x = BigInt("0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");

    it("message 'sample'", () => {
        expect(generateNonceRFC6979(q, x, sha256("sample"))).toBe(
            BigInt("0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60")
        );
    });

    it("message 'test'", () => {
        expect(generateNonceRFC6979(q, x, sha256("test"))).toBe(
            BigInt("0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0")
        );
    });
});

describe("Deterministic ECDSA on secp256k1", () => {
    const d = generatePrivateKey();
    const Q = encodePublicKeyPoint_ECDSA(generatePublicKey(d)!);

    it("signs the same message twice with the same signature", () => {
        const a = sign("Alice pays 10 to Bob", d);
        const b = sign("Alice pays 10 to Bob", d);
        expect(a).toEqual(b);
    });

    it("gives different signatures (and different r) for different messages", () => {
        const a = sign("message A", d);
        const b = sign("message B", d);
        expect(a.r).not.toBe(b.r);
    });

    it("produces signatures that verify", () => {
        const { r, s } = sign("hello", d);
        expect(verify("hello", encodeSignature_ECDSA(r, s), Q)).toBe(true);
    });

    it("uses exactly the RFC 6979 nonce: r = x(k*G) mod n", () => {
        const message = "check the nonce";
        const k = generateNonceRFC6979(order, d, sha256(message));
        const R = scalarMultiply(k, base_G)!;
        expect(sign(message, d).r).toBe(mod(R.x, order));
    });

    it("different private keys give different nonces for the same message", () => {
        const h = sha256("same message");
        expect(generateNonceRFC6979(order, 1n, h)).not.toBe(generateNonceRFC6979(order, 2n, h));
    });

    it("always returns a nonce in [1, n-1]", () => {
        for (let i = 0; i < 50; i++) {
            const k = generateNonceRFC6979(order, d, sha256("msg" + i));
            expect(k >= 1n && k < order).toBe(true);
        }
    });

    it("two messages signed with the same key no longer leak the key (no nonce reuse)", () => {
        // Classic attack: if r1 == r2 then d can be recovered. With RFC 6979 this never happens.
        const a = sign("first message", d);
        const b = sign("second message", d);
        expect(a.r === b.r).toBe(false);
    });
});
