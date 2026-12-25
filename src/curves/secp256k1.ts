import { mod, modInverse, modPow } from "../math/modular";
import { a, b, base_G, order, p } from "./secp256k1_parameter";
import { randomBytes } from "crypto";
import { Point } from "./shared_utility";

function isOnCurve(P: Point): boolean {

    if (P === null) {
        return true;
    }

    const left = modPow(P.y, 2n, p);

    const right = mod(modPow(P.x, 3n, p) + b , p);

    return left === right;
}

function pointNegate(P: Point): Point {

    if (P === null) {
        return null;
    }

    return {
        x: P.x,
        y: mod(-P.y, p)
    };
}

function pointAdd(P: Point, Q: Point): Point {
    if (P === null) return Q;

    if (Q === null) return P;

    let lambda: bigint;

    if (P.x === Q.x) {

        if (mod(P.y + Q.y, p) === 0n) {
            return null;
        }

        const numerator = 3n * P.x * P.x + a;
        const denominator = 2n * P.y;

        lambda = mod(numerator * modInverse(denominator, p),p);

    } else {

        const numerator = Q.y - P.y;
        const denominator = Q.x - P.x;

        lambda = mod(numerator * modInverse(denominator, p), p);
    }

    const x3 = mod(lambda * lambda - P.x - Q.x, p);

    const y3 = mod(lambda * (P.x - x3) - P.y, p);

    return { x: x3, y: y3 };
}


function scalarMultiply(k: bigint, P: Point): Point {
    if (k < 0n) {
        throw new Error("Negative scalar");
    }

    let result: Point = null;
    let current = P;

    while (k > 0n) {

        if (k % 2n === 1n) {
            result = pointAdd(result, current);
        }

        current = pointAdd(current, current);

        k = k / 2n;
    }

    return result;
}

/**
 * 
 * Montgomery ladder, for SECRET scalars (private key, nonce).
 *
 * Double-and-add does an addition only for the bits equal to 1, so its running time
 * depends on the Hamming weight of the scalar (measured: about 2x between weight 1 and
 * weight 256). The ladder does exactly one addition and one doubling for EVERY bit.
 *
 * Invariant at each step: R1 = R0 + P.
 *   bit 0:  R1 = R0 + R1, R0 = 2 R0
 *   bit 1:  R0 = R0 + R1, R1 = 2 R1
 *
 * The scalar is also made a fixed 257-bit number (k + n or k + 2n, same point since
 * n*P = O) so that the number of iterations and the first values do not depend on k.
 *
 * Limits: this removes the dependence on the number of 1 bits, which we measured.
 * It is NOT truly constant-time: BigInt multiplication and our modInverse (Euclid)
 * still take a data-dependent time, and the ternary below is a branch.
 * 
 */
function scalarMultiplyLadder(k: bigint, P: Point): Point {
    if (k < 0n) {
        throw new Error("Negative scalar");
    }

    k = k % order;

    if (k === 0n || P === null) {
        return null;
    }

    // Force bit 256 to 1: 2^256 <= kk < 2^257
    let kk = k + order;
    if ((kk >> 256n) !== 1n) {
        kk = k + 2n * order;
    }

    let R0: Point = P;
    let R1: Point = pointAdd(P, P);

    for (let i = 255n; i >= 0n; i--) {
        const bit = (kk >> i) & 1n;

        const sum = pointAdd(R0, R1);
        const toDouble = bit === 1n ? R1 : R0;
        const doubled = pointAdd(toDouble, toDouble);

        if (bit === 1n) {
            R0 = sum;
            R1 = doubled;
        } else {
            R0 = doubled;
            R1 = sum;
        }
    }

    return R0;
}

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


export {
    isOnCurve,
    pointNegate,
    pointAdd,
    scalarMultiply,
    scalarMultiplyLadder,
    generatePrivateKey,
    generatePublicKey
};