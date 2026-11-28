import { sign as ecdsaSign , verify as  ecdsaVerify, encodeSignature_ECDSA, generatePrivateKey, generatePublicKey} from "../crypto/ecdsa";
import { CryptoProvider } from "./crypto_provider";
import {  decodePublicKeyPoint_ECDSA, encodePublicKeyPoint_ECDSA, Point } from "../curves/shared_utility";

export class ECDSAProvider implements CryptoProvider {

    readonly algorithm = "ECDSA";

    generateKeys() {
        const privateKey = generatePrivateKey();

        const publicPoint = generatePublicKey(privateKey);

        if (publicPoint === null) {
            throw new Error("Invalid public key");
        }

        const publicKey = encodePublicKeyPoint_ECDSA(publicPoint);

        return {
            privateKey,
            publicKey
        };
    }

    sign(message: string, privateKey: unknown): Buffer {
        if (typeof privateKey !== "bigint") {
            throw new Error("Invalid ECDSA private key");
        }

        const { r, s } = ecdsaSign(message, privateKey);

        return encodeSignature_ECDSA(r, s);
    }

    verify(message: string,signature: Buffer,publicKey: Buffer): boolean {
        return ecdsaVerify(message, signature, publicKey);
    }
}


export function createECDSAProvider(): CryptoProvider {
    return new ECDSAProvider();
}