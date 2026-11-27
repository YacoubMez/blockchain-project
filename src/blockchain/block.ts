
import { createHash } from "node:crypto";
import { Transaction } from "./transaction";

export class Block {
    public readonly timestamp: number;
    public readonly previousHash: string;
    public readonly transactions: Transaction[];

    public readonly merkleRoot: string;

    public nonce: number;
    public hash: string;

    constructor(
        transactions: Transaction[],
        previousHash: string
    ) {
        this.timestamp = Date.now();
        this.previousHash = previousHash;
        this.transactions = transactions;

        this.merkleRoot = this.calculateMerkleRoot();

        this.nonce = 0;
        this.hash = this.calculateHash();
    }

    private calculateMerkleRoot(): string {
        if (this.transactions.length === 0) {
            return createHash("sha256")
                .update("")
                .digest("hex");
        }

        let hashes = this.transactions.map(transaction =>
            createHash("sha256")
                .update(transaction.getMessage())
                .update(transaction.signature)
                .digest("hex")
        );

        while (hashes.length > 1) {
            const nextLevel: string[] = [];

            for (let i = 0; i < hashes.length; i += 2) {
                const left = hashes[i];
                const right = hashes[i + 1] ?? left;

                const combinedHash = createHash("sha256")
                    .update(left! + right!)
                    .digest("hex");

                nextLevel.push(combinedHash);
            }

            hashes = nextLevel;
        }

        return hashes[0]!;
    }

    calculateHash(): string {
        const header = {
            timestamp: this.timestamp,
            previousHash: this.previousHash,
            merkleRoot: this.merkleRoot,
            nonce: this.nonce
        };

        return createHash("sha256")
            .update(JSON.stringify(header))
            .digest("hex");
    }


    mine(difficulty: number): void {
        if (!Number.isInteger(difficulty) || difficulty < 0 || difficulty > 64) {
            throw new Error("Invalid mining difficulty");
        }

        const target = "0".repeat(difficulty);

        // Keep changing the nonce until we find a valid hash
        while (!this.hash.startsWith(target)) {
            this.nonce++;
            this.hash = this.calculateHash();
        }

        console.log("Block successfully mined!");
        console.log("Hash:", this.hash);
        console.log("Nonce:", this.nonce);
    }

}
