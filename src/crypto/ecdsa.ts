import { createHash } from "node:crypto";
import { randomBytes } from "node:crypto";
import { base_G, order, Point } from "../curves/secp256k1_parameter";
import { mod, modInverse } from "../math/modular";
import { isOnCurve, pointAdd, scalarMultiply } from "../curves/secp256k1";

type Signature = {
    r: bigint;
    s: bigint;
};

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

 // s = k^-1 (z + rd) mod n or k is random secret, z is the hash of the message, r is the x-coordinate of the point R = kG, d is the private key, and n is the order of the curve.

function sign(message: string, privateKey: bigint) {

    const z = hashMessage(message);

    const k = generateNonce(order);

    const R = scalarMultiply(k, base_G);

    if (R === null) {
        throw new Error("Invalid nonce");
    }

    const r = mod(R.x, order);

    if (r === 0n) {
        throw new Error("Invalid signature: r is zero");
    }

    const kInverse = modInverse(k, order);

    const s = mod(
        kInverse * (z + r * privateKey),
        order
    );

    if (s === 0n) {
        throw new Error("Invalid signature: s is zero");
    }

    return { r, s };

}

// R = S^-1 * z * G + S^-1 * r * Q, where S is the signature, z is the hash of the message, G is the base point, and Q is the public key.


function verify(message: string , signature: Signature , publicKey: Point): boolean {

    const { r, s } = signature;

    if (r <= 0n || r >= order || s <= 0n || s >= order) {
        return false;
    }

    if (publicKey === null || !isOnCurve(publicKey)) {
        return false;
    }

    const z = hashMessage(message);

    const w = modInverse(s, order);

    const u1 = mod(z * w, order);
    const u2 = mod(r * w, order);

    const point1 = scalarMultiply(u1, base_G);
    const point2 = scalarMultiply(u2, publicKey);

    const X = pointAdd(point1, point2);

    if (X === null) {
        return false;
    }


    return mod(X.x, order) === r;
}

export {
    sign,
    verify
}; 