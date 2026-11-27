
import { IWallet } from "./wallet";

export class Transaction {
    public readonly from: string;
    public readonly to: string;
    public readonly amount: number;
    public readonly timestamp: number;
    public readonly algorithm: string;
    public readonly publicKey: Buffer;
    public readonly signature: Buffer;

    constructor(
        sender: IWallet,
        receiverAddress: string,
        amount: number
    ) {
        if (amount <= 0 || !Number.isFinite(amount)) {
            throw new Error("Invalid transaction amount");
        }

        this.from = sender.address;
        this.to = receiverAddress;
        this.amount = amount;
        this.timestamp = Date.now();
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
            algorithm: this.algorithm,
            publicKey: this.publicKey.toString("hex")
        });
    }
}


export function createTransaction(
    sender: IWallet,
    receiverAddress: string,
    amount: number
): Transaction {
    return new Transaction(sender, receiverAddress, amount);
}