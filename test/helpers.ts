import { createHash } from "node:crypto";

import { base_G, order } from "../src/curves/secp256k1_parameter";
import { scalarMultiply } from "../src/curves/secp256k1";
import { hashMessage } from "../src/crypto/ecdsa";
import { mod, modInverse } from "../src/math/modular";

// Utilitaires partagés par les tests d'attaques.
export function sha256(data: string | Buffer): Buffer {
    return createHash("sha256").update(data).digest();
}

/**
 * Signature ECDSA « naïve » avec un nonce k IMPOSÉ et sans la règle low-s.
 * C'est ce que ferait un signataire défectueux. Ne jamais utiliser en production.
 */

export function signWithNonce(message: string, privateKey: bigint, k: bigint): { r: bigint; s: bigint } {
    const z = hashMessage(message);
    const R = scalarMultiply(k, base_G);

    if (R === null) {
        throw new Error("Invalid nonce");
    }

    const r = mod(R.x, order);
    const s = mod(modInverse(k, order) * (z + r * privateKey), order);

    return { r, s };
}

export const isLowS = (s: bigint): boolean => s <= order / 2n;

/** Forme canonique publiée : (r, s) avec s <= (n-1)/2. */
export const toLowS = (sig: { r: bigint; s: bigint }): { r: bigint; s: bigint } =>
    isLowS(sig.s) ? sig : { r: sig.r, s: order - sig.s };
