
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";

import { createECDSAProvider } from "./blockchain/ecdsa_provider";
import { createEdDSAProvider } from "./blockchain/eddsa_provider";
import { createWallet, Wallet } from "./blockchain/wallet";
import { Transaction } from "./blockchain/transaction";
import { Chain } from "./blockchain/chain";

const ecdsaProvider = createECDSAProvider();
const eddsaProvider = createEdDSAProvider();


const chain = new Chain(
    [ecdsaProvider, eddsaProvider],
    3
);

const wallets = new Map<string, Wallet>();


const rl = createInterface({
    input: stdin,
    output: stdout
});

function showHelp(): void {
    console.log(`
        ========== BLOCKCHAIN CLI ==========

        Wallet commands:
        wallet <name> <ecdsa|eddsa>    Create a wallet
        wallets                        List wallets

        Transaction commands:
        send <from> <to> <amount>      Create a transaction
        pending                        Show pending transactions

        Mining commands:
        mine                           Mine pending transactions

        Blockchain commands:
        chain                          Display blockchain
        verify                         Verify blockchain integrity

        Other:
        help                           Show commands
        exit                           Exit application

        ====================================
    `);
}

function showWallets(): void {
    if (wallets.size === 0) {
        console.log("No wallets created.");
        return;
    }

    for (const [name, wallet] of wallets) {
        console.log(`
            Name: ${name}
            Address: ${wallet.address}
            Algorithm: ${wallet.algorithm}
        `);
    }
}

function createUserWallet(name: string, scheme: string): void {
    if (wallets.has(name)) {
        console.log("Wallet name already exists.");
        return;
    }

    let provider;

    if (scheme === "ecdsa") {
        provider = ecdsaProvider;
    } else if (scheme === "eddsa") {
        provider = eddsaProvider;
    } else {
        console.log("Unknown signature scheme.");
        return;
    }

    const wallet = createWallet(provider);

    wallets.set(name, wallet);

    console.log(`Wallet '${name}' created successfully.`);
    console.log("Address:", wallet.address);
    console.log("Algorithm:", wallet.algorithm);
}

function sendTransaction(
    from: string,
    to: string,
    amountText: string
): void {
    const sender = wallets.get(from);
    const receiver = wallets.get(to);

    if (!sender || !receiver) {
        console.log("Sender or receiver wallet does not exist.");
        return;
    }

    const amount = Number(amountText);

    if (!Number.isFinite(amount) || amount <= 0) {
        console.log("Invalid amount.");
        return;
    }

    const transaction = new Transaction(
        sender,
        receiver.address,
        amount,
        chain.getNextNonce(sender.address)
    );

    const accepted = chain.addTransaction(transaction);

    if (accepted) {
        console.log("Transaction successfully added!");
        console.log("From:", from);
        console.log("To:", to);
        console.log("Amount:", amount);
        console.log("Signature scheme:", transaction.algorithm);
    }
}

function showPendingTransactions(): void {
    const pending = chain.pendingTransactions;

    if (pending.length === 0) {
        console.log("No pending transactions.");
        return;
    }

    pending.forEach((tx, index) => {
        console.log(`
            Transaction #${index + 1}
            From:${tx.from}
            To:${tx.to}
            Amount:${tx.amount}
            Nonce:${tx.nonce}
            Algorithm:${tx.algorithm}
            Signature:${tx.signature.toString("hex").slice(0, 24)}
        `);
    });
}

function showChain(): void {
    console.log(`\nBlockchain contains ${chain.blocks.length} blocks.`);

    chain.blocks.forEach((block, index) => {
        console.log(`
                ========== BLOCK ${index} ==========

                Previous hash: ${block.previousHash}
                Hash: ${block.hash}
                Merkle root: ${block.merkleRoot}
                Nonce: ${block.nonce}
                Transactions:${block.transactions.length}
                Timestamp:${new Date(block.timestamp).toISOString()}
            `);

        block.transactions.forEach((tx, txIndex) => {
            console.log(`
                Transaction ${txIndex + 1}
                From:${tx.from}
                To: ${tx.to}
                Amount:${tx.amount}
                Scheme:${tx.algorithm}
            `);
        });
    });
}

async function main(): Promise<void> {
    console.log("Blockchain Simulation CLI");

    showHelp();

    while (true) {
        const line = await rl.question("blockchain> ");
        const args = line.trim().split(/\s+/);

        const command = args[0]?.toLowerCase();

        try {
            switch (command) {
                case "wallet":
                    if (args.length !== 3) {
                        console.log("Usage: wallet <name> <ecdsa|eddsa>");
                        break;
                    }
                    const name = args[1];
                    const scheme = args[2];

                    if (!name || !scheme) {
                        console.log("Usage: wallet <name> <ecdsa|eddsa>");
                        break;
                    }


                    createUserWallet(name, scheme.toLowerCase());
                    break;

                case "wallets":
                    showWallets();
                    break;

                case "send":
                    if (args.length !== 4) {
                        console.log("Usage: send <from> <to> <amount>");
                        break;
                    }

                    sendTransaction(args[1]!, args[2]!, args[3]!);
                    break;

                case "pending":
                    showPendingTransactions();
                    break;

                case "mine":
                    chain.minePendingTransactions();
                    break;

                case "chain":
                    showChain();
                    break;

                case "verify":
                    console.log(
                        chain.isChainValid()
                            ? "Blockchain is valid."
                            : "Blockchain is INVALID!"
                    );
                    break;

                case "help":
                    showHelp();
                    break;

                case "exit":
                    console.log("End Sumilation.");
                    rl.close();
                    return;

                case "":
                    break;

                default:
                    console.log("Unknown command. Type 'help'.");
            }
        } catch (error) {
            console.error(
                "Error:",
                error instanceof Error ? error.message : error
            );
        }
    }
}

main();
