function mod(a: bigint, p: bigint): bigint {
    return ((a % p) + p) % p;
}

function modAdd(a: bigint, b: bigint, p: bigint): bigint {
    return mod(a + b, p);
}

function modSub(a: bigint, b: bigint, p: bigint): bigint {
    return mod(a - b, p);
}

function modMul(a: bigint, b: bigint, p: bigint): bigint {
    return mod(a * b, p);
}

// a^n = (a^2)^n/2 if n is even, and a^n = a * (a^2)^(n-1)/2 if n is odd. This is called exponentiation by squaring and is efficient for large n.


function modPow(a: bigint, n: bigint, p: bigint): bigint {
    if (n < 0n) {
        throw new Error("Negative exponent");
    }

    let result = 1n;
    a = mod(a, p);

    while (n > 0n) {
        if (n % 2n === 1n) {
            result = modMul(result, a, p);
        }

        a = modMul(a, a, p);
        n = n / 2n;
    }

    return result;
}

// bezout's identity: ax + by = gcd(a, b) and if gcd(a, b) = 1 then ax + by = 1, so ax ≡ 1 (mod b) and x is the modular inverse of a mod b.

function modInverse(a: bigint, p: bigint): bigint {
    let oldR = mod(a, p);
    let r = p;

    let oldS = 1n;
    let s = 0n;

    while (r !== 0n) {
        const q = oldR / r;

        [oldR, r] = [r, oldR - q * r];
        [oldS, s] = [s, oldS - q * s];
    }

    if (oldR !== 1n) {
        throw new Error("Modular inverse does not exist");
    }

    return mod(oldS, p);
}

export {
    mod,
    modAdd,
    modSub,
    modMul,
    modPow,
    modInverse
};