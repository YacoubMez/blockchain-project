
import { createHash } from "node:crypto";
import { CryptoProvider } from "./crypto_provider";

export interface IWallet {
    readonly publicKey: Buffer;
    readonly address: string;
    readonly algorithm: string;

    sign(message: string): Buffer;
}

export class Wallet implements IWallet {
    private readonly privateKey: unknown;
    public readonly publicKey: Buffer;
    public readonly address: string;
    public readonly algorithm: string;

    constructor(private readonly provider: CryptoProvider) {
        const keys = this.provider.generateKeys();

        this.privateKey = keys.privateKey;
        this.publicKey = keys.publicKey;
        this.algorithm = this.provider.algorithm;

        this.address = createHash("sha256")
            .update(this.algorithm)
            .update(this.publicKey)
            .digest("hex");
    }

    sign(message: string): Buffer {
        return this.provider.sign(message, this.privateKey);
    }
}


export function createWallet(provider: CryptoProvider): Wallet {
    return new Wallet(provider);
}