
export interface CryptoProvider {
    readonly algorithm: string;

    generateKeys(): { privateKey: unknown;publicKey: Buffer};

    sign(message: string, privateKey: unknown): Buffer;
     verify(message: string, signature: Buffer,publicKey: Buffer): boolean;
}
