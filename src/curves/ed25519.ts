import { createHash } from "crypto";
import { mod, modInverse, modPow } from "../math/modular";
import { base_B, d, IDENTITY, L, p } from "./ed25519_parameter";
import { Point } from "./shared_utility";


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


function deriveSecretKey(seed: Buffer): {scalar: bigint ; prefix: Buffer} {
    if (seed.length !== 32) {
        throw new Error("Ed25519 seed must be 32 bytes");
    }

    const h = createHash("sha512")
        .update(seed)
        .digest();

    const a = Buffer.from(h.subarray(0, 32));

    a[0]! &= 248;
    a[31]! &= 63;
    a[31]! |= 64;

    const scalar = BigInt(
        "0x" + Buffer.from(a).reverse().toString("hex")
    );

    const prefix = Buffer.from(h.subarray(32, 64));

    return { scalar, prefix };
}

function generatePublicKey(a: bigint): Buffer {
    const A = scalarMultiply(a, base_B);
    return encodePoint(A);
}

function toLittleEndian(value: bigint, length: number): Buffer {
    const result = Buffer.alloc(length);

    for (let i = 0; i < length; i++) {
        result[i] = Number(value & 0xffn);
        value >>= 8n;
    }

    return result;
}

function encodePoint(P: Point): Buffer {
    if (P === null) {
        throw new Error("Cannot encode the point at infinity");
    }

    const sign = P.x & 1n;

    const encoded = P.y | (sign << 255n);

    return toLittleEndian(encoded, 32);
}

function fromLittleEndian(bytes: Buffer): bigint {
    let result = 0n;

    for (let i = bytes.length - 1; i >= 0; i--) {
        result = (result << 8n) | BigInt(bytes[i]!);
    }

    return result;
}

function decodePoint(encoded: Buffer): Point {
    if (encoded.length !== 32) {
        throw new Error("Invalid encoded point length");
    }

    const bytes = Buffer.from(encoded);

    const sign = bytes[31]! >> 7;

    bytes[31]! &= 127;

    const y = fromLittleEndian(bytes);

    if (y >= p) {
        throw new Error("Invalid y coordinate");
    }

    const y2 = mod(y * y, p);

    const numerator = mod(y2 - 1n, p);
    const denominator = mod(d * y2 + 1n, p);

    const x2 = mod(
        numerator * modInverse(denominator, p),
        p
    );


    let x = modPow(x2, (p + 3n) / 8n, p);

    if (mod(x * x, p) !== x2) {
        x = mod(x * modPow(2n, (p - 1n) / 4n, p), p);
    }

    if (mod(x * x, p) !== x2) {
        throw new Error("Invalid encoded point");
    }

    if (Number(x & 1n) !== sign) {
        x = mod(-x, p);
    }

    if (x === 0n && sign === 1) {
        throw new Error("Invalid x sign bit");
    }

    return { x, y };
}

function generateNonce(prefix: Buffer, message: Buffer): bigint {
    const hash = createHash("sha512")
        .update(prefix)
        .update(message)
        .digest();

    const r = BigInt(
        "0x" + Buffer.from(hash).reverse().toString("hex")
    );

    return r % L;
}

function generateR(r: bigint): Point {
    return scalarMultiply(r, base_B);
}

function generateChallenge(
    encodedR: Buffer,
    encodedA: Buffer,
    message: Buffer
): bigint {
    const hash = createHash("sha512")
        .update(encodedR)
        .update(encodedA)
        .update(message)
        .digest();

    const k = BigInt(
        "0x" + Buffer.from(hash).reverse().toString("hex")
    );

    return k % L;
}

function generateS(
    r: bigint,
    k: bigint,
    a: bigint
): bigint {
    return mod(r + k * a, L);
}

function encodeSignature(R: Buffer, S: bigint): Buffer {
    const encodedS = toLittleEndian(S, 32);

    return Buffer.concat([R, encodedS]);
}



export {
    isOnCurve,
    pointAdd,
    scalarMultiply,
    deriveSecretKey,
    generatePublicKey,
    encodePoint,
    decodePoint,
    generateNonce,
    generateR,
    generateChallenge,
    generateS,
    encodeSignature,
    fromLittleEndian,
};