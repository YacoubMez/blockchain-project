import { createHash } from "crypto";
import { mod, modInverse, modPow } from "../math/modular";
import { base_B, d, IDENTITY, L, p } from "./ed25519_parameter";
import { Point, toLittleEndian } from "./shared_utility";


function isOnCurve(P: Point): boolean {
    if (P === null) {
        return false;
    }

    const x2 = mod(P.x * P.x, p);
    const y2 = mod(P.y * P.y, p);

    const left = mod(-x2 + y2, p);

    const right = mod(
        1n + d * x2 * y2,
        p
    );

    return left === right;
}


function pointAdd(P: Point, Q: Point): Point {
    if (P === null) return Q;
    if (Q === null) return P;

    const x1y2 = mod(P.x * Q.y, p);
    const y1x2 = mod(P.y * Q.x, p);

    const y1y2 = mod(P.y * Q.y, p);
    const x1x2 = mod(P.x * Q.x, p);

    const product = mod(d * x1x2 * y1y2, p);

    const numeratorX = mod(x1y2 + y1x2, p);
    const denominatorX = mod(1n + product, p);

    const numeratorY = mod(y1y2 + x1x2, p);
    const denominatorY = mod(1n - product, p);

    const x3 = mod(numeratorX * modInverse(denominatorX, p),p );

    const y3 = mod(numeratorY * modInverse(denominatorY, p), p);

    return { x: x3, y: y3 };
}



function scalarMultiply(k: bigint, P: Point): Point {
    if (k < 0n) {
        throw new Error("Negative scalar");
    }

    let result: Point = IDENTITY;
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




export {
    isOnCurve,
    pointAdd,
    scalarMultiply,
};