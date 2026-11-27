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

        lambda = mod(
            numerator * modInverse(denominator, p),
            p
        );

    } else {

        const numerator = Q.y - P.y;
        const denominator = Q.x - P.x;

        lambda = mod(
            numerator * modInverse(denominator, p),
            p
        );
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

function generatePrivateKey(): bigint {
    let privateKey: bigint;

    do {
        privateKey = BigInt("0x" + randomBytes(32).toString("hex"));
    } while (privateKey === 0n || privateKey >= order);

    return privateKey;
}

function generatePublicKey(privateKey: bigint): Point {
    if (privateKey <= 0n || privateKey >= order) {
        throw new Error("Invalid private key");
    }

    return scalarMultiply(privateKey, base_G);
}


export {
    isOnCurve,
    pointNegate,
    pointAdd,
    scalarMultiply,
    generatePrivateKey,
    generatePublicKey
};