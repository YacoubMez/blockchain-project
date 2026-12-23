
import { IWallet } from "./wallet";

export class Transaction {
    public readonly from: string;
    public readonly to: string;
    public readonly amount: number;
    public readonly timestamp: number;
    public readonly nonce: number;
    public readonly algorithm: string;
    public readonly publicKey: Buffer;
    public readonly signature: Buffer;

    constructor(
        sender: IWallet,
        receiverAddress: string,
        amount: number,
        nonce: number
    ) {
        if (amount <= 0 || !Number.isFinite(amount)) {
            throw new Error("Invalid transaction amount");
        }

        if (!Number.isSafeInteger(nonce) || nonce < 0) {
            throw new Error("Invalid transaction nonce");
        }

        this.from = sender.address;
        this.to = receiverAddress;
        this.amount = amount;
        this.timestamp = Date.now();
        this.nonce = nonce;
        this.algorithm = sender.algorithm;
        this.publicKey = sender.publicKey;

        this.signature = sender.sign(this.getMessage());
    }

    getMessage(): string {
        return JSON.stringify({
            from: this.from,
            to: this.to,
            amount: this.amount,
            timestamp: this.timestamp,
            nonce: this.nonce,
            algorithm: this.algorithm,
            publicKey: this.publicKey.toString("hex")
        });
    }
}


export function createTransaction(
    sender: IWallet,
    receiverAddress: string,
    amount: number,
    nonce: number
): Transaction {
    return new Transaction(sender, receiverAddress, amount, nonce);
}