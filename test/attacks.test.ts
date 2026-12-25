import { describe, it, expect, vi, beforeAll } from "vitest";

import { base_G, order } from "../src/curves/secp256k1_parameter";
import { pointAdd, scalarMultiply } from "../src/curves/secp256k1";
import { mod, modInverse } from "../src/math/modular";
import { generatePublicKey, hashMessage, sign, verify, encodeSignature_ECDSA } from "../src/crypto/ecdsa";
import { generateNonceRFC6979 } from "../src/crypto/rfc6979";
import { encodePublicKeyPoint_ECDSA } from "../src/curves/shared_utility";
import type { Point } from "../src/curves/shared_utility";

import { sha256, signWithNonce, toLowS, isLowS } from "./helpers";

// Les tests de ce fichier DÉMONTRENT des attaques sur un signataire défectueux. Ils affichent
// les valeurs intermédiaires pour pouvoir les citer dans le rapport. Les valeurs sont fixes
// (reproductibles) : la clé et le nonce sont dérivés de deux chaînes de caractères.

const log = console.log.bind(console);

beforeAll(() => {
    vi.spyOn(console, "log").mockImplementation(() => {});
});

const hex = (x: bigint): string => x.toString(16).padStart(64, "0");
const short = (x: bigint): string => hex(x).slice(0, 16) + "...";

const d = mod(BigInt("0x" + sha256("ARMO-demo-private-key").toString("hex")), order);
const kFixed = mod(BigInt("0x" + sha256("ARMO-demo-nonce").toString("hex")), order);
const Qpoint = generatePublicKey(d)!;
const Q = encodePublicKeyPoint_ECDSA(Qpoint);

const m1 = "Alice paie 10 DA a Bob";
const m2 = "Alice paie 1000 DA a Mallory";

describe("Attaque 1 : réutilisation du nonce ECDSA", () => {

    it("retrouve la clé privée à partir de deux signatures publiées qui partagent le nonce", () => {
        // Le signataire défectueux réutilise k. Les signatures publiées sont mises sous forme low-s.
        const raw1 = signWithNonce(m1, d, kFixed);
        const raw2 = signWithNonce(m2, d, kFixed);
        const pub1 = toLowS(raw1);
        const pub2 = toLowS(raw2);

        // Pour le vérificateur du projet, les deux signatures sont valides...
        expect(verify(m1, encodeSignature_ECDSA(pub1.r, pub1.s), Q)).toBe(true);
        expect(verify(m2, encodeSignature_ECDSA(pub2.r, pub2.s), Q)).toBe(true);

        // ... mais r est identique : le défaut se voit à l'œil nu.
        expect(pub1.r).toBe(pub2.r);

        // L'attaquant ne sait pas quels s ont été remplacés par n - s : il essaie les 4 combinaisons
        // et garde celle dont la clé candidate redonne la clé publique.
        const z1 = hashMessage(m1);
        const z2 = hashMessage(m2);
        let dRecovered = 0n;
        let kRecovered = 0n;

        for (const s1 of [pub1.s, order - pub1.s]) {
            for (const s2 of [pub2.s, order - pub2.s]) {
                const diff = mod(s1 - s2, order);
                if (diff === 0n) continue;

                const k = mod((z1 - z2) * modInverse(diff, order), order);
                const candidate = mod((s1 * k - z1) * modInverse(pub1.r, order), order);
                const point = scalarMultiply(candidate, base_G);

                if (point !== null && point.x === Qpoint.x && point.y === Qpoint.y) {
                    dRecovered = candidate;
                    kRecovered = k;
                }
            }
        }

        expect(dRecovered).toBe(d);
        expect(kRecovered).toBe(kFixed);

        // Avec la clé retrouvée, l'attaquant signe à la place d'Alice.
        const forgedMessage = "Alice paie 5000 DA a Mallory";
        const forged = sign(forgedMessage, dRecovered);

        expect(verify(forgedMessage, encodeSignature_ECDSA(forged.r, forged.s), Q)).toBe(true);

        log("[ATTAQUE 1] réutilisation du nonce");
        log("  d      =", short(d));
        log("  k      =", short(kFixed));
        log("  r      =", short(pub1.r), "(identique dans les deux signatures)");
        log("  s1     =", short(raw1.s), " low-s:", isLowS(raw1.s));
        log("  s2     =", short(raw2.s), " low-s:", isLowS(raw2.s));
        log("  k rec. =", short(kRecovered));
        log("  d rec. =", short(dRecovered), dRecovered === d ? "-> CLÉ PRIVÉE RETROUVÉE" : "-> échec");
    });

    it("la règle low-s ne protège pas contre cette attaque", () => {
        // Remplacer s par n - s revient à remplacer k par -k : l'équation reste linéaire en d.
        const { r, s } = signWithNonce(m1, d, kFixed);
        const sTwin = order - s;
        const z = hashMessage(m1);

        const dFromS = mod((s * kFixed - z) * modInverse(r, order), order);
        const dFromTwin = mod((sTwin * mod(-kFixed, order) - z) * modInverse(r, order), order);

        expect(dFromS).toBe(d);
        expect(dFromTwin).toBe(d);
    });

});

describe("Attaque 2 : nonce biaisé (ici k < 2^16)", () => {

    it("retrouve la clé privée par recherche exhaustive", () => {
        const k = 51234n;
        const { r, s } = signWithNonce(m1, d, k);
        const z = hashMessage(m1);

        const start = performance.now();
        let R: Point = null;
        let found = 0n;

        for (let candidate = 1n; candidate < 65536n; candidate++) {
            R = pointAdd(R, base_G);

            if (mod(R!.x, order) === r) {
                found = candidate;
                break;
            }
        }

        const elapsed = performance.now() - start;
        const dRecovered = mod((s * found - z) * modInverse(r, order), order);

        expect(found).toBe(k);
        expect(dRecovered).toBe(d);

        log("[ATTAQUE 2] nonce de 16 bits");
        log("  k =", k.toString(), "| candidats essayés :", found.toString(), "| temps :", Math.round(elapsed), "ms");
        log("  d rec. =", short(dRecovered), dRecovered === d ? "-> CLÉ PRIVÉE RETROUVÉE" : "-> échec");
    }, 120000);

});

describe("Contre-mesure : le nonce déterministe de la RFC 6979", () => {

    it("deux messages différents donnent deux valeurs de r différentes", () => {
        const a = sign(m1, d);
        const b = sign(m2, d);

        expect(a.r).not.toBe(b.r);
    });

    it("le même message donne toujours la même signature", () => {
        expect(sign(m1, d)).toEqual(sign(m1, d));
    });

    it("sur 200 messages, aucun nonce ne se répète", () => {
        const seen = new Set<bigint>();

        for (let i = 0; i < 200; i++) {
            seen.add(generateNonceRFC6979(order, d, sha256("message " + i)));
        }

        expect(seen.size).toBe(200);
    });

    it("le nonce dépend de la clé privée : une autre clé, un autre nonce", () => {
        const h = sha256(m1);

        expect(generateNonceRFC6979(order, d, h)).not.toBe(generateNonceRFC6979(order, d + 1n, h));
    });

});
