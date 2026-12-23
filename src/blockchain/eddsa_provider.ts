
import { randomBytes } from "node:crypto";
import {
    deriveSecretKey,
    sign as eddsaSign,
    verify as eddsaVerify,
    encodeSignature_EDDSA
} from "../crypto/eddsa";

import {
    scalarMultiplyLadder,
} from "../curves/ed25519";

import { base_B } from "../curves/ed25519_parameter";
import { CryptoProvider } from "./crypto_provider";
import { encodePoint_EDDSA } from "../curves/shared_utility";

export class EdDSAProvider implements CryptoProvider {

    readonly algorithm = "EdDSA";

    generateKeys() {
        const privateKey = randomBytes(32);

        const { scalar } = deriveSecretKey(privateKey);

        const publicPoint = scalarMultiplyLadder(scalar, base_B);

        const publicKey = encodePoint_EDDSA(publicPoint);

        return { privateKey, publicKey };
    }

    sign(message: string, privateKey: unknown): Buffer {
        if (!Buffer.isBuffer(privateKey)) {
            throw new Error("Invalid EdDSA private key");
        }

        const { encodedR, S } = eddsaSign(privateKey, Buffer.from(message, "utf8"));

        return encodeSignature_EDDSA(encodedR, S);
    }

    verify(message: string,signature: Buffer,publicKey: Buffer): boolean {
        return eddsaVerify( publicKey, Buffer.from(message, "utf8"), signature);
    }
}


export function createEdDSAProvider(): CryptoProvider {
    return new EdDSAProvider();
}
