import { createHmac } from "node:crypto";

// Deterministic nonce generation, RFC 6979 section 3.2 (HMAC-SHA-256 variant).
//
// Idea: instead of drawing k at random (a bad random number generator, or the same
// k reused twice, leaks the private key), derive k from the private key and the
// message hash with an HMAC-based generator. Same (key, message) => same k, and
// two different messages give unrelated k.
//
// The function only depends on the group order q, so it works for any curve.

// Take the leftmost qlen bits of a byte string and read them as an integer.
function bits2int(b: Buffer, qlen: number): bigint {
    let value = b.length === 0 ? 0n : BigInt("0x" + b.toString("hex"));
    const blen = b.length * 8;

    if (blen > qlen) {
        value >>= BigInt(blen - qlen);
    }

    return value;
}

// Integer -> big-endian byte string of fixed length rlen.
function int2octets(x: bigint, rlen: number): Buffer {
    return Buffer.from(x.toString(16).padStart(rlen * 2, "0"), "hex");
}

// Hash -> integer reduced modulo q -> byte string of length rlen.
function bits2octets(b: Buffer, q: bigint, qlen: number, rlen: number): Buffer {
    const z1 = bits2int(b, qlen);
    const z2 = z1 % q;

    return int2octets(z2, rlen);
}

/**
 * @param q  order of the base point
 * @param x  private key, in [1, q-1]
 * @param h1 hash of the message (here SHA-256(message), 32 bytes)
 * @returns  nonce k in [1, q-1]
 */
function generateNonceRFC6979(q: bigint, x: bigint, h1: Buffer): bigint {
    const qlen = q.toString(2).length;
    const rlen = Math.ceil(qlen / 8);

    const xOctets = int2octets(x, rlen);
    const hOctets = bits2octets(h1, q, qlen, rlen);

    const hmac = (key: Buffer, ...parts: Buffer[]): Buffer =>
        createHmac("sha256", key).update(Buffer.concat(parts)).digest();

    // Step b, c: initial state
    let V: Buffer = Buffer.alloc(32, 0x01);
    let K: Buffer = Buffer.alloc(32, 0x00);

    // Steps d, e: mix the private key and the message hash into K and V
    K = hmac(K, V, Buffer.from([0x00]), xOctets, hOctets);
    V = hmac(K, V);
    K = hmac(K, V, Buffer.from([0x01]), xOctets, hOctets);
    V = hmac(K, V);

    // Step h: produce candidates until one falls in [1, q-1]
    for (;;) {
        let T: Buffer = Buffer.alloc(0);

        while (T.length * 8 < qlen) {
            V = hmac(K, V);
            T = Buffer.concat([T, V]);
        }

        const k = bits2int(T, qlen);

        if (k >= 1n && k < q) {
            return k;
        }

        K = hmac(K, V, Buffer.from([0x00]));
        V = hmac(K, V);
    }
}

export { generateNonceRFC6979 };
