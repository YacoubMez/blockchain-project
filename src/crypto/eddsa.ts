import { createHash } from "crypto";
import { pointAdd, scalarMultiply, scalarMultiplyLadder } from "../curves/ed25519";
import { base_B, L } from "../curves/ed25519_parameter";
import { decodePoint_EDDSA, encodePoint_EDDSA, fromLittleEndian, Point, toLittleEndian } from "../curves/shared_utility";
import { mod } from "../math/modular";


function generateNonce(prefix: Buffer, message: Buffer): bigint {
    const hash = createHash("sha512")
        .update(prefix)
        .update(message)
        .digest();

    const r = BigInt("0x" + Buffer.from(hash).reverse().toString("hex"));

    return r % L;
}

function generateR(r: bigint): Point {
    return scalarMultiplyLadder(r, base_B);
}

function generateChallenge(encodedR: Buffer,encodedA: Buffer, message: Buffer): bigint {
    const hash = createHash("sha512")
        .update(encodedR)
        .update(encodedA)
        .update(message)
        .digest();

    const k = BigInt("0x" + Buffer.from(hash).reverse().toString("hex"));

    return k % L;
}

function generateS( r: bigint,k: bigint,a: bigint): bigint {
    return mod(r + k * a, L);
}

function encodeSignature_EDDSA(R: Buffer, S: bigint): Buffer {
    const encodedS = toLittleEndian(S, 32);

    return Buffer.concat([R, encodedS]);
}



function deriveSecretKey(seed: Buffer): {scalar: bigint ; prefix: Buffer} {
    if (seed.length !== 32) {
        throw new Error("Ed25519 seed must be 32 bytes");
    }

    const h = createHash("sha512").update(seed).digest();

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
    const A = scalarMultiplyLadder(a, base_B);
    return encodePoint_EDDSA(A);
}


// S = r + k * a mod L, where r is the nonce, k is the challenge, and a is the private scalar.


function sign(seed: Buffer, message: Buffer) {
    const { scalar: a, prefix } = deriveSecretKey(seed);


    // a and r are secret scalars: ladder
    const A = scalarMultiplyLadder(a, base_B);
    const encodedA = encodePoint_EDDSA(A);

    const r = generateNonce(prefix, message);

    const R = scalarMultiplyLadder(r, base_B);
    const encodedR = encodePoint_EDDSA(R);

    const k = generateChallenge(encodedR, encodedA, message);

    const S = mod(r + k * a, L);

    return {encodedR, S};
}

// SB = (r + k * a)B => SB = rB + K*aB => SB = R + K*PK where B is base_point , PK is public_key .

function verify(publicKey: Buffer,message: Buffer,signature: Buffer): boolean {

    if (publicKey.length !== 32 || signature.length !== 64) {
        return false;
    }

    const encodedR = signature.subarray(0, 32);
    const encodedS = signature.subarray(32, 64);

    let A: Point;
    let R: Point;

    try {
        A = decodePoint_EDDSA(publicKey);
        R = decodePoint_EDDSA(encodedR);
    } catch {
        return false;
    }

    const S = fromLittleEndian(Buffer.from(encodedS));

    if (S >= L) {
        return false;
    }

    // Hardening: refuse a public key of small order (the 8 torsion points, among them
    // the identity). With such a key, a signature such as R = identity, S = 0 is
    // accepted for ANY message, because [k]A is the identity whatever k is.
    const eightA = scalarMultiply(8n, A);
    if (eightA !== null && eightA.x === 0n && eightA.y === 1n) {
        return false;
    }

    const k = generateChallenge(encodedR, publicKey, message);

    // Cofactored equation, the one RFC 8032 section 5.1.7 gives as its reference:
    // [8][S]B = [8]R + [8][k]A, i.e. [8] of both sides of [S]B = R + [k]A.
    // Single and batch verification then always agree, whatever torsion R and A carry.
    const left = scalarMultiply(8n * S, base_B);

    const right = scalarMultiply(8n, pointAdd(R, scalarMultiply(k, A)));

    return (
        left !== null &&
        right !== null &&
        left.x === right.x &&
        left.y === right.y
    );
}


export {
    sign,
    verify,
    deriveSecretKey,
    generatePublicKey,
    generateNonce,
    generateR,
    generateChallenge,
    generateS,
    encodeSignature_EDDSA
};