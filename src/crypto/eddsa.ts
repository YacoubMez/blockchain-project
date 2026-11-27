import { decodePoint, deriveSecretKey, encodePoint, encodeSignature, fromLittleEndian, generateChallenge, generateNonce, pointAdd, scalarMultiply } from "../curves/ed25519";
import { base_B, L } from "../curves/ed25519_parameter";
import { Point } from "../curves/shared_utility";
import { mod } from "../math/modular";

function sign(seed: Buffer, message: Buffer): Buffer {
    const { scalar: a, prefix } = deriveSecretKey(seed);


    const A = scalarMultiply(a, base_B);
    const encodedA = encodePoint(A);

    const r = generateNonce(prefix, message);

    const R = scalarMultiply(r, base_B);
    const encodedR = encodePoint(R);

    const k = generateChallenge(encodedR, encodedA, message);

    const S = mod(r + k * a, L);

    return encodeSignature(encodedR, S);
}

function verify(publicKey: Buffer,message: Buffer,signature: Buffer): boolean {

    if (publicKey.length !== 32 || signature.length !== 64) {
        return false;
    }

    const encodedR = signature.subarray(0, 32);
    const encodedS = signature.subarray(32, 64);

    let A: Point;
    let R: Point;

    try {
        A = decodePoint(publicKey);
        R = decodePoint(encodedR);
    } catch {
        return false;
    }

    const S = fromLittleEndian(Buffer.from(encodedS));

    if (S >= L) {
        return false;
    }

    const k = generateChallenge(encodedR, publicKey, message);

    const left = scalarMultiply(S, base_B);

    const right = pointAdd(
        R,
        scalarMultiply(k, A)
    );

    return (
        left !== null &&
        right !== null &&
        left.x === right.x &&
        left.y === right.y
    );
}


export {
    sign,
    verify
};