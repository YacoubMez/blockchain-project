
import { randomBytes } from "node:crypto";
import {
    sign as eddsaSign,
    verify as eddsaVerify
} from "../crypto/eddsa";

import {
    deriveSecretKey,
    scalarMultiply,
    encodePoint
} from "../curves/ed25519";

import { base_B } from "../curves/ed25519_parameter";
import { CryptoProvider } from "./crypto_provider";

export class EdDSAProvider implements CryptoProvider {

    readonly algorithm = "EdDSA";

    generateKeys() {
        const privateKey = randomBytes(32);

        const { scalar } = deriveSecretKey(privateKey);

        const publicPoint = scalarMultiply(scalar, base_B);

        const publicKey = encodePoint(publicPoint);

        return { privateKey, publicKey };
    }

    sign(message: string, privateKey: unknown): Buffer {
        if (!Buffer.isBuffer(privateKey)) {
            throw new Error("Invalid EdDSA private key");
        }

        return eddsaSign(
            privateKey,
            Buffer.from(message, "utf8")
        );
    }

    verify(
        message: string,
        signature: Buffer,
        publicKey: Buffer
    ): boolean {
        return eddsaVerify(
            publicKey,
            Buffer.from(message, "utf8"),
            signature
        );
    }
}


export function createEdDSAProvider(): CryptoProvider {
    return new EdDSAProvider();
}