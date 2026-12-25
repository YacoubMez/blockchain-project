import { describe, it, expect } from "vitest";

import { isOnCurve, scalarMultiply } from "../src/curves/secp256k1";
import { base_G, order } from "../src/curves/secp256k1_parameter";

import {
    generatePrivateKey,
    generatePublicKey,
    sign,
    verify,
    encodeSignature_ECDSA
} from "../src/crypto/ecdsa";

import { encodePublicKeyPoint_ECDSA } from "../src/curves/shared_utility";


describe("secp256k1 tests", () => {

    it("should generate a private key in the valid range", () => {
        const privateKey = generatePrivateKey();

        expect(privateKey).toBeGreaterThan(0n);
        expect(privateKey).toBeLessThan(order);
    });

    it("should reject private key 0", () => {
        expect(() => generatePublicKey(0n)).toThrow();
    });

    it("should accept private key 1", () => {
        const publicKey = generatePublicKey(1n);

        expect(publicKey).toEqual(base_G);
    });

    it("should accept private key n-1", () => {
        const publicKey = generatePublicKey(order - 1n);

        expect(isOnCurve(publicKey)).toBe(true);
    });

    it("should reject private key n", () => {
        expect(() => generatePublicKey(order)).toThrow();
    });

    it("should verify that nG is the point at infinity", () => {
        const result = scalarMultiply(order, base_G);

        expect(result).toBeNull();
    });

});


describe("ECDSA signature tests", () => {

    const privateKey = 12345n;

    const publicPoint = generatePublicKey(privateKey);

    const publicKey = encodePublicKeyPoint_ECDSA(publicPoint);

    const message = "Hello Blockchain";


    it("should generate a valid signature", () => {

        const signature = sign(message, privateKey);

        expect(signature.r).toBeGreaterThan(0n);
        expect(signature.r).toBeLessThan(order);

        expect(signature.s).toBeGreaterThan(0n);
        expect(signature.s).toBeLessThan(order);
    });

    it("should verify a valid signature", () => {

        const signature = sign(message, privateKey);
        const encodedSignature = encodeSignature_ECDSA(signature.r, signature.s);

        expect(verify(message, encodedSignature, publicKey)).toBe(true);
    });

    it("should reject a modified message", () => {

        const signature = sign(message, privateKey);
        const encodedSignature = encodeSignature_ECDSA(signature.r, signature.s);

        expect(verify("Modified message", encodedSignature, publicKey)).toBe(false);
    });

    it("should reject a modified signature", () => {

        const signature = sign(message, privateKey);

        const modifiedSignature = {
            r: signature.r,
            s: (signature.s + 1n) % order
        };

        const encodedModifiedSignature = encodeSignature_ECDSA(
            modifiedSignature.r,
            modifiedSignature.s
        );

        expect(verify(message, encodedModifiedSignature, publicKey)).toBe(false);
    });

    it("should reject a signature with r = 0", () => {

        const signature = encodeSignature_ECDSA(0n, 1n);

        expect(verify(message, signature, publicKey)).toBe(false);
    });

    it("should reject a signature with s = n", () => {
        
        const signature = encodeSignature_ECDSA(1n, order);

        expect(verify(message, signature, publicKey)).toBe(false);
    });

    it("should reject a signature with the wrong public key", () => {

        const signature = sign(message, privateKey);
        const encodedSignature = encodeSignature_ECDSA(signature.r, signature.s);

        const wrongPublicPoint = generatePublicKey(54321n);
        const wrongPublicKey = encodePublicKeyPoint_ECDSA(wrongPublicPoint);

        expect(verify(message, encodedSignature, wrongPublicKey)).toBe(false);
    });

    it("should reject signing with private key 0", () => {
        expect(() => sign(message, 0n)).toThrow();
    });

    it("should reject signing with private key n", () => {
        expect(() => sign(message, order)).toThrow();
    });

});