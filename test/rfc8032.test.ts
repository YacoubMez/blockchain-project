import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import {
    deriveSecretKey,
    encodeSignature_EDDSA,
    generatePublicKey,
    sign,
    verify
} from "../src/crypto/eddsa";

// Vecteurs de test de la RFC 8032, section 7.1 (Ed25519, sans contexte ni pré-hachage).
// Les chaînes hexadécimales sont découpées comme dans la RFC (lignes de 32 caractères).

const hex = (...lines: string[]): Buffer => Buffer.from(lines.join(""), "hex");

interface Vector {
    name: string;
    secretKey: Buffer;
    publicKey: Buffer;
    message: Buffer;
    signature: Buffer;
}


const vectors: Vector[] = [
    {
        name: "TEST 1 (empty message)",
        secretKey: hex(
            "9d61b19deffd5a60ba844af492ec2cc4",
            "4449c5697b326919703bac031cae7f60"
        ),
        publicKey: hex(
            "d75a980182b10ab7d54bfed3c964073a",
            "0ee172f3daa62325af021a68f707511a"
        ),
        message: Buffer.alloc(0),
        signature: hex(
            "e5564300c360ac729086e2cc806e828a",
            "84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46b",
            "d25bf5f0595bbe24655141438e7a100b"
        )
    },
    {
        name: "TEST 2 (1 byte)",
        secretKey: hex(
            "4ccd089b28ff96da9db6c346ec114e0f",
            "5b8a319f35aba624da8cf6ed4fb8a6fb"
        ),
        publicKey: hex(
            "3d4017c3e843895a92b70aa74d1b7ebc",
            "9c982ccf2ec4968cc0cd55f12af4660c"
        ),
        message: hex("72"),
        signature: hex(
            "92a009a9f0d4cab8720e820b5f642540",
            "a2b27b5416503f8fb3762223ebdb69da",
            "085ac1e43e15996e458f3613d0f11d8c",
            "387b2eaeb4302aeeb00d291612bb0c00"
        )
    },
    {
        name: "TEST 3 (2 bytes)",
        secretKey: hex(
            "c5aa8df43f9f837bedb7442f31dcb7b1",
            "66d38535076f094b85ce3a2e0b4458f7"
        ),
        publicKey: hex(
            "fc51cd8e6218a1a38da47ed00230f058",
            "0816ed13ba3303ac5deb911548908025"
        ),
        message: hex("af82"),
        signature: hex(
            "6291d657deec24024827e69c3abe01a3",
            "0ce548a284743a445e3680d7db5ac3ac",
            "18ff9b538d16f290ae67f760984dc659",
            "4a7c15e9716ed28dc027beceea1ec40a"
        )
    },
    {
        name: "TEST SHA(abc) (64 bytes)",
        secretKey: hex(
            "833fe62409237b9d62ec77587520911e",
            "9a759cec1d19755b7da901b96dca3d42"
        ),
        publicKey: hex(
            "ec172b93ad5e563bf4932c70e1245034",
            "c35467ef2efd4d64ebf819683467e2bf"
        ),
        // Le message de ce vecteur est SHA-512("abc").
        message: createHash("sha512").update("abc").digest(),
        signature: hex(
            "dc2a4459e7369633a52b1bf277839a00",
            "201009a3efbf3ecb69bea2186c26b589",
            "09351fc9ac90b3ecfdfbc7c66431e030",
            "3dca179c138ac17ad9bef1177331a704"
        )
    }
];

describe("RFC 8032 section 7.1: Ed25519 test vectors", () => {

    for (const v of vectors) {

        describe(v.name, () => {

            it("derives the public key from the secret key", () => {
                
                const { scalar } = deriveSecretKey(v.secretKey);

                expect(generatePublicKey(scalar).equals(v.publicKey)).toBe(true);
            });

            it("produces exactly the signature of the RFC", () => {

                const { encodedR, S } = sign(v.secretKey, v.message);

                expect(encodeSignature_EDDSA(encodedR, S).equals(v.signature)).toBe(true);
            });

            it("verifies the signature of the RFC", () => {

                expect(verify(v.publicKey, v.message, v.signature)).toBe(true);
            });

            it("rejects the signature when one bit of the message changes", () => {

                const altered = Buffer.concat([v.message, Buffer.from([0x01])]);

                expect(verify(v.publicKey, altered, v.signature)).toBe(false);
            });

            it("rejects the signature when one bit of S changes", () => {

                const altered = Buffer.from(v.signature);
                altered[40]! ^= 0x01;

                expect(verify(v.publicKey, v.message, altered)).toBe(false);
            });

        });

    }

});
