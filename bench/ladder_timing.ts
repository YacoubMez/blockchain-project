// Does the running time of a scalar multiplication depend on the secret scalar?
// We time k*G for scalars of 255 bits with a chosen number of bits equal to 1 (Hamming weight),
// with double-and-add (variable time) and with the Montgomery ladder.
//
// Run:  npx vite-node bench/ladder_timing.ts

import { randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";

import { scalarMultiply as secpMul, scalarMultiplyLadder as secpLadder } from "../src/curves/secp256k1";
import { base_G } from "../src/curves/secp256k1_parameter";
import { scalarMultiply as edMul, scalarMultiplyLadder as edLadder } from "../src/curves/ed25519";
import { base_B } from "../src/curves/ed25519_parameter";

// scalar of 255 bits (bit 254 set) with exactly `hw` bits equal to 1
function scalarWithWeight(hw: number): bigint {
    const positions = Array.from({ length: 254 }, (_, i) => i);
    for (let i = positions.length - 1; i > 0; i--) {
        const j = randomBytes(4).readUInt32LE() % (i + 1);
        [positions[i], positions[j]] = [positions[j]!, positions[i]!];
    }
    let k = 1n << 254n;
    for (const pos of positions.slice(0, hw - 1)) k |= 1n << BigInt(pos);
    return k;
}

const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;

const weights = [1, 32, 64, 128, 192, 255];
const reps = 50;
const out: Record<string, Record<string, number[]>> = {};

for (const [curve, plain, ladder, P] of [
    ["secp256k1", secpMul, secpLadder, base_G],
    ["Ed25519", edMul, edLadder, base_B]
] as const) {
    // warm-up
    for (let i = 0; i < 5; i++) { plain(scalarWithWeight(128), P as any); ladder(scalarWithWeight(128), P as any); }

    // Les mesures sont ENTRELACÉES (un tour = un essai pour chaque poids et chaque méthode) :
    // une dérive lente de la machine (fréquence, voisins) touche alors tous les poids de la même façon.
    const a: number[][] = weights.map(() => []);
    const b: number[][] = weights.map(() => []);

    for (let round = 0; round < reps; round++) {
        weights.forEach((w, i) => {
            const k = scalarWithWeight(w);
            let t0 = performance.now();
            plain(k, P as any);
            a[i]!.push(performance.now() - t0);

            t0 = performance.now();
            ladder(k, P as any);
            b[i]!.push(performance.now() - t0);
        });
    }

    const da = a.map(median);
    const lb = b.map(median);
    out[curve] = { doubleAndAdd: da, ladder: lb };

    console.log(`\n${curve}   (median of ${reps} runs, ms)`);
    console.log("Hamming weight        " + weights.map(w => String(w).padStart(7)).join(""));
    console.log("double-and-add        " + da.map(x => x.toFixed(2).padStart(7)).join(""));
    console.log("ladder                " + lb.map(x => x.toFixed(2).padStart(7)).join(""));
    console.log(`slowest / fastest:    double-and-add x${(Math.max(...da) / Math.min(...da)).toFixed(2)}   ladder x${(Math.max(...lb) / Math.min(...lb)).toFixed(2)}`);
}

console.log("\n" + JSON.stringify({ weights, ...out }));
