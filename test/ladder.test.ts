import { describe, it, expect } from "vitest";
import { randomBytes } from "node:crypto";

import { scalarMultiply as secpMul, scalarMultiplyLadder as secpLadder } from "../src/curves/secp256k1";
import { base_G, order } from "../src/curves/secp256k1_parameter";
import { scalarMultiply as edMul, scalarMultiplyLadder as edLadder } from "../src/curves/ed25519";
import { base_B, L, p } from "../src/curves/ed25519_parameter";

const rand256 = (): bigint => BigInt("0x" + randomBytes(32).toString("hex"));

describe("Montgomery ladder = double-and-add (secp256k1)", () => {

    const edge = [0n, 1n, 2n, 3n, 255n, 256n, order - 1n, order, order + 1n, 2n ** 128n, 2n ** 255n];

    for (const k of edge) {

        it(`k = ${k.toString(16).slice(0, 12)}${k.toString(16).length > 12 ? "..." : ""}`, () => {

            expect(secpLadder(k, base_G)).toEqual(secpMul(k, base_G));

        });
    }

    it("30 random scalars", () => {
        for (let i = 0; i < 30; i++) {

            const k = rand256() % order;

            expect(secpLadder(k, base_G)).toEqual(secpMul(k, base_G));
        }
    });

    it("small scalars below 2^129 (the case that needs the k + 2n branch)", () => {
        for (let i = 0; i < 10; i++) {

            const k = rand256() >> 130n;

            expect(secpLadder(k, base_G)).toEqual(secpMul(k, base_G));
        }
    });

    it("rejects a negative scalar", () => {
        expect(() => secpLadder(-1n, base_G)).toThrow();
    });
});

describe("Montgomery ladder = double-and-add (Ed25519)", () => {

    const edge = [0n, 1n, 2n, 3n, 8n, L - 1n, L, L + 1n, 2n ** 254n + 8n];

    for (const k of edge) {
        it(`k = ${k.toString(16).slice(0, 12)}${k.toString(16).length > 12 ? "..." : ""}`, () => {

            expect(edLadder(k, base_B)).toEqual(edMul(k, base_B));
        });
    }

    it("20 random scalars", () => {
        for (let i = 0; i < 20; i++) {

            const k = rand256() >> 1n;

            expect(edLadder(k, base_B)).toEqual(edMul(k, base_B));
        }
    });

    it("also correct on a point of small order, (0, -1) of order 2", () => {
        const T = { x: 0n, y: p - 1n };

        for (const k of [1n, 2n, 3n, 1000n, 1001n]) {

            expect(edLadder(k, T)).toEqual(edMul(k, T));
        }
    });

    it("rejects a negative scalar and a scalar above 2^256", () => {

        expect(() => edLadder(-1n, base_B)).toThrow();
        
        expect(() => edLadder(2n ** 256n, base_B)).toThrow();

    });
});
