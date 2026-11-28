import { mod, modInverse, modPow } from "../math/modular";
import { d, p } from "./ed25519_parameter";

type Point = {
    x: bigint;
    y: bigint;
} | null;


function encodePublicKeyPoint_ECDSA(publicKey: Point): Buffer {
    if (publicKey === null) {
        throw new Error("Invalid public key");
    }

    return Buffer.from(
        "04" +
        publicKey.x.toString(16).padStart(64, "0") +
        publicKey.y.toString(16).padStart(64, "0"),
        "hex"
    );
}

function decodePublicKeyPoint_ECDSA(publicKey: Buffer): Point {
    if (publicKey.length !== 65 || publicKey[0] !== 4) {
        throw new Error("Invalid public key");
    }

    const x = BigInt("0x" + publicKey.subarray(1, 33).toString("hex"));
    const y = BigInt("0x" + publicKey.subarray(33, 65).toString("hex"));

   
    return { x, y };
}

function toLittleEndian(value: bigint, length: number): Buffer {
    const result = Buffer.alloc(length);

    for (let i = 0; i < length; i++) {
        result[i] = Number(value & 0xffn);
        value >>= 8n;
    }

    return result;
}

function encodePoint_EDDSA(P: Point): Buffer {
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

function decodePoint_EDDSA(encoded: Buffer): Point {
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

    const x2 = mod(numerator * modInverse(denominator, p) ,p );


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


export {
    encodePublicKeyPoint_ECDSA,
    decodePublicKeyPoint_ECDSA,
    encodePoint_EDDSA,
    decodePoint_EDDSA,
    fromLittleEndian,
    toLittleEndian
};

export type { Point };