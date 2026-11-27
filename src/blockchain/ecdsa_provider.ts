import {
    generatePrivateKey,
    generatePublicKey
} from "../curves/secp256k1";
import { sign as ecdsaSign , verify as  ecdsaVerify} from "../crypto/ecdsa";
import { CryptoProvider } from "./crypto_provider";
import { Point } from "../curves/shared_utility";

export class ECDSAProvider implements CryptoProvider {

    readonly algorithm = "ECDSA";

    generateKeys() {
        const privateKey = generatePrivateKey();

        const publicPoint = generatePublicKey(privateKey);

        if (publicPoint === null) {
            throw new Error("Invalid public key");
        }

        const publicKey = Buffer.from(
            "04" +
            publicPoint.x.toString(16).padStart(64, "0") +
            publicPoint.y.toString(16).padStart(64, "0"),
            "hex"
        );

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

        const encodedR = r.toString(16).padStart(64, "0");
        const encodedS = s.toString(16).padStart(64, "0");

        return Buffer.from(encodedR + encodedS, "hex");
    }

    verify(message: string,signature: Buffer,publicKey: Buffer): boolean {

        if (signature.length !== 64 || publicKey.length !== 65) {
            return false;
        }

        const r = BigInt(
            "0x" + signature.subarray(0, 32).toString("hex")
        );

        const s = BigInt(
            "0x" + signature.subarray(32, 64).toString("hex")
        );

        if (publicKey[0] !== 4) {
            return false;
        }

        const point: Point = {
            x: BigInt("0x" + publicKey.subarray(1, 33).toString("hex")),
            y: BigInt("0x" + publicKey.subarray(33, 65).toString("hex"))
        };

        return ecdsaVerify(message, { r, s }, point);
    }
}


export function createECDSAProvider(): CryptoProvider {
    return new ECDSAProvider();
}