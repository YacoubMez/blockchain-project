
import { createHash } from "node:crypto";
import { CryptoProvider } from "./crypto_provider";
import { Transaction } from "./transaction";
import { Block } from "./block";

export class Chain {
    private readonly providers: Map<string, CryptoProvider>;

    public readonly pendingTransactions: Transaction[] = [];
    public readonly blocks: Block[] = [];

    public readonly difficulty: number;
    public readonly maxTransactionsPerBlock = 3;

    constructor(providers: CryptoProvider[],difficulty: number = 3) {
        this.providers = new Map();
        this.difficulty = difficulty;

        for (const provider of providers) {
            this.providers.set(provider.algorithm, provider);
        }

        const genesisBlock = new Block([],"0".repeat(64));

        this.blocks.push(genesisBlock);
    }

    verifyTransaction(transaction: Transaction): boolean {
        const provider = this.providers.get(transaction.algorithm);

        if (!provider) {
            return false;
        }

        const calculatedAddress = createHash("sha256")
            .update(transaction.algorithm)
            .update(transaction.publicKey)
            .digest("hex");

        if (calculatedAddress !== transaction.from) {
            return false;
        }

        return provider.verify(
            transaction.getMessage(),
            transaction.signature,
            transaction.publicKey
        );
    }

    addTransaction(transaction: Transaction): boolean {
        if (!this.verifyTransaction(transaction)) {
            console.log("Invalid transaction");
            return false;
        }

        this.pendingTransactions.push(transaction);

        console.log("Transaction accepted into pending pool");

        return true;
    }

    getLatestBlock(): Block | null {
        return this.blocks[this.blocks.length - 1] || null;
    }


    minePendingTransactions(): void {
        if (this.pendingTransactions.length === 0) {
            console.log("No pending transactions");
            return;
        }


        const selectedTransactions =this.pendingTransactions.slice( 0,this.maxTransactionsPerBlock);

        const block = new Block(selectedTransactions,this.getLatestBlock()!.hash);

        console.log("Mining new block...");

        block.mine(this.difficulty);

        this.blocks.push(block);

        this.pendingTransactions.splice( 0,selectedTransactions.length);

        console.log("Block added to blockchain!");
        console.log("Transactions included:", selectedTransactions.length);
        console.log("Remaining pending:", this.pendingTransactions.length);
    }

    isChainValid(): boolean {
        for (let i = 0; i < this.blocks.length; i++) {
            const currentBlock = this.blocks[i];

            if (!currentBlock) {
                return false;
            }

            if (currentBlock!.hash !== currentBlock!.calculateHash()) return false;
            

            if (!currentBlock!!.hash.startsWith("0".repeat(this.difficulty))) return false;
            

            if (i > 0) {
                const previousBlock = this.blocks[i - 1];

                if (currentBlock!.previousHash !== previousBlock!.hash) return false;
                
            }

            const reconstructedBlock = new Block(currentBlock!.transactions,currentBlock!.previousHash );

            if (currentBlock!.merkleRoot !== reconstructedBlock!.merkleRoot) {
                return false;
            }


            for (const transaction of currentBlock!.transactions) {
                if (!this.verifyTransaction(transaction)) return false;
                
            }
        }

        return true;
    }
}
