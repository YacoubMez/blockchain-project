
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
        genesisBlock.mine(this.difficulty);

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

    /**
     * Nonce that the next transaction of `address` must carry: the number of its
     * transactions already in a block plus those waiting in the pending pool.
     */
    getNextNonce(address: string): number {
        let count = 0;

        for (const block of this.blocks) {
            for (const transaction of block.transactions) {
                if (transaction.from === address) count++;
            }
        }

        for (const transaction of this.pendingTransactions) {
            if (transaction.from === address) count++;
        }

        return count;
    }

    addTransaction(transaction: Transaction): boolean {
        if (!this.verifyTransaction(transaction)) {
            console.log("Invalid transaction");
            return false;
        }

        // Replay protection: a transaction that was already accepted (or is out of order)
        // carries an old nonce and is refused.
        if (transaction.nonce !== this.getNextNonce(transaction.from)) {
            console.log("Invalid transaction nonce (replay or out of order)");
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

        block.mine(this.difficulty);

        this.blocks.push(block);

        this.pendingTransactions.splice( 0,selectedTransactions.length);

    }

    isChainValid(): boolean {
        // nonce expected next for each sender, rebuilt while walking the chain
        const expectedNonce = new Map<string, number>();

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

                const expected = expectedNonce.get(transaction.from) ?? 0;
                if (transaction.nonce !== expected) return false;
                expectedNonce.set(transaction.from, expected + 1);
            }
        }

        return true;
    }
}
