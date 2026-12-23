import { describe, it, expect } from "vitest";

import { sign, verify, generatePrivateKey, generatePublicKey, encodeSignature_ECDSA, hashMessage } from "../src/crypto/ecdsa";
import { encodePublicKeyPoint_ECDSA } from "../src/curves/shared_utility";
import { base_G, order } from "../src/curves/secp256k1_parameter";
import { scalarMultiply, pointAdd } from "../src/curves/secp256k1";
import { mod, modInverse } from "../src/math/modular";

describe("ECDSA low-s rule (signature malleability)", () => {
    const d = generatePrivateKey();
    const Qpoint = generatePublicKey(d)!;
    const Q = encodePublicKeyPoint_ECDSA(Qpoint);
    const half = order / 2n;

    it("sign() always outputs s <= (n-1)/2", () => {
        for (let i = 0; i < 40; i++) {
            const { s } = sign("message number " + i, d);
            expect(s <= half).toBe(true);
        }
    });

    it("accepts the canonical signature", () => {
        const { r, s } = sign("pay 10", d);
        expect(verify("pay 10", encodeSignature_ECDSA(r, s), Q)).toBe(true);
    });

    it("rejects the malleated twin (r, n - s)", () => {
        const { r, s } = sign("pay 10", d);
        const twin = encodeSignature_ECDSA(r, order - s);
        expect(verify("pay 10", twin, Q)).toBe(false);
    });

    it("the twin IS mathematically valid: only the low-s rule rejects it", () => {
        // Redo the verification equation by hand with s' = n - s: it gives -R, same x as R.
        const message = "pay 10";
        const { r, s } = sign(message, d);
        const sPrime = order - s;

        const z = hashMessage(message);
        const w = modInverse(sPrime, order);
        const X = pointAdd(
            scalarMultiply(mod(z * w, order), base_G),
            scalarMultiply(mod(r * w, order), Qpoint)
        )!;

        expect(mod(X.x, order)).toBe(r);
    });

    it("rejects a signature whose s is exactly (n+1)/2 (just above the limit)", () => {
        const { r } = sign("boundary", d);
        expect(verify("boundary", encodeSignature_ECDSA(r, half + 1n), Q)).toBe(false);
    });
});
