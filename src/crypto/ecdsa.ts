import { createHash } from "node:crypto";
import { randomBytes } from "node:crypto";
import { base_G, order, Point } from "../curves/secp256k1_parameter";
import { mod, modInverse } from "../math/modular";
import { isOnCurve, pointAdd, scalarMultiply, scalarMultiplyLadder } from "../curves/secp256k1";
import { decodePublicKeyPoint_ECDSA } from "../curves/shared_utility";
import { generateNonceRFC6979 } from "./rfc6979";

type Signature = {
    r: bigint;
    s: bigint;
};

function generatePrivateKey(): bigint {
    let privateKey: bigint;

    do {
        privateKey = BigInt("0x" + randomBytes(32).toString("hex"));
    } while (privateKey === 0n || privateKey >= order);

    return privateKey;
}

function generatePublicKey(privateKey: bigint): Point {
    if (privateKey <= 0n || privateKey >= order) throw new Error("Invalid private key");
    

    return scalarMultiplyLadder(privateKey, base_G);
}


function hashMessage(message: string): bigint {
    const hash = createHash("sha256")
        .update(message)
        .digest("hex");

    return BigInt("0x" + hash);
}

function generateNonce(order: bigint): bigint {
    let k: bigint;

    do {
        k = BigInt("0x" + randomBytes(32).toString("hex"));
    } while (k === 0n || k >= order);

    return k;
}

function encodeSignature_ECDSA(r: bigint, s: bigint): Buffer {
    const encodedR = r.toString(16).padStart(64, "0");
    const encodedS = s.toString(16).padStart(64, "0");

    return Buffer.from(encodedR + encodedS, "hex");
}

 // s = k^-1 (z + rd) mod n or k is random secret, z is the hash of the message, r is the x-coordinate of the point R = kG, d is the private key, and n is the order of the curve.

function sign(message: string, privateKey: bigint) {

    if (privateKey <= 0n || privateKey >= order) {
        throw new Error("Invalid private key");
    }

    const z = hashMessage(message);

    // Deterministic nonce (RFC 6979): derived from the private key and the message hash.
    // generateNonce(order) (random) is kept above but is no longer used by sign().
    const k = generateNonceRFC6979(
        order,
        privateKey,
        createHash("sha256").update(message).digest()
    );

    // k is secret: use the ladder, not double-and-add
    const R = scalarMultiplyLadder(k, base_G);

    if (R === null) {
        throw new Error("Invalid nonce");
    }

    const r = mod(R.x, order);

    if (r === 0n) {
        throw new Error("Invalid signature: r is zero");
    }

    const kInverse = modInverse(k, order);

    let s = mod(
        kInverse * (z + r * privateKey),
        order
    );

    // Low-s rule (BIP 62 / BIP 146): (r, s) and (r, n - s) are both mathematically valid
    // because x(-R) = x(R). We always output the smaller one, and verify() refuses the other.

    if (s > order / 2n) {
        s = order - s;
    }

    if (s === 0n) {
        throw new Error("Invalid signature: s is zero");
    }

    return { r, s };

}

// R = S^-1 * z * G + S^-1 * r * Q, where S is the signature, z is the hash of the message, G is the base point, and Q is the public key.


function verify(message: string , signature: Buffer , publicKey: Buffer): boolean {

    if (signature.length !== 64 || publicKey.length !== 65) {
        return false;
    }

    const r = BigInt("0x" + signature.subarray(0, 32).toString("hex"));

    const s = BigInt("0x" + signature.subarray(32, 64).toString("hex"));

    if (publicKey[0] !== 4) 
        return false;
    
    const publicKeyPoint: Point = decodePublicKeyPoint_ECDSA(publicKey);

    if (r <= 0n || r >= order || s <= 0n || s >= order) {
        return false;
    }

    // Low-s rule: reject the malleable twin (r, n - s) of a canonical signature
    
    if (s > order / 2n) {
        return false;
    }

    if (publicKey === null || !isOnCurve(publicKeyPoint)) {
        return false;
    }

    const z = hashMessage(message);

    const w = modInverse(s, order);

    const u1 = mod(z * w, order);
    const u2 = mod(r * w, order);

    const point1 = scalarMultiply(u1, base_G);
    const point2 = scalarMultiply(u2, publicKeyPoint);

    const X = pointAdd(point1, point2);

    if (X === null) {
        return false;
    }


    return mod(X.x, order) === r;
}

export {
    sign,
    verify, 
    generatePrivateKey,
    generatePublicKey,
    encodeSignature_ECDSA,
    hashMessage,
    generateNonce
}; 