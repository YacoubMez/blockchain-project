import { describe, it, expect, beforeEach, vi } from "vitest";

import { Chain } from "../src/blockchain/chain";
import { Block } from "../src/blockchain/block";
import { Transaction } from "../src/blockchain/transaction";
import { createWallet, Wallet } from "../src/blockchain/wallet";
import { createECDSAProvider } from "../src/blockchain/ecdsa_provider";
import { createEdDSAProvider } from "../src/blockchain/eddsa_provider";

// The chain prints a line for every accepted or refused transaction: keep the test output clean.
vi.spyOn(console, "log").mockImplementation(() => {});

describe("Replay protection with an account nonce", () => {
    const ecdsa = createECDSAProvider();
    const eddsa = createEdDSAProvider();

    let chain: Chain;
    let alice: Wallet;   // ECDSA
    let bob: Wallet;     // EdDSA

    beforeEach(() => {
        chain = new Chain([ecdsa, eddsa], 1);
        alice = createWallet(ecdsa);
        bob = createWallet(eddsa);
    });

    const pay = (from: Wallet, to: Wallet, amount: number, nonce = chain.getNextNonce(from.address)) =>
        new Transaction(from, to.address, amount, nonce);

    it("a fresh account has nonce 0, and it grows with every accepted transaction", () => {
        expect(chain.getNextNonce(alice.address)).toBe(0);

        expect(chain.addTransaction(pay(alice, bob, 1))).toBe(true);
        expect(chain.getNextNonce(alice.address)).toBe(1);

        expect(chain.addTransaction(pay(alice, bob, 2))).toBe(true);
        expect(chain.getNextNonce(alice.address)).toBe(2);
    });

    it("refuses the same transaction submitted twice (still pending)", () => {
        const tx = pay(alice, bob, 10);

        expect(chain.addTransaction(tx)).toBe(true);
        expect(chain.addTransaction(tx)).toBe(false);
        expect(chain.pendingTransactions.length).toBe(1);
    });

    it("refuses a replay after the transaction was mined", () => {
        const tx = pay(alice, bob, 10);

        chain.addTransaction(tx);
        chain.minePendingTransactions();

        expect(chain.addTransaction(tx)).toBe(false);
        expect(chain.pendingTransactions.length).toBe(0);
        expect(chain.isChainValid()).toBe(true);
    });

    it("works the same for EdDSA senders", () => {
        const tx = pay(bob, alice, 3);

        expect(chain.addTransaction(tx)).toBe(true);
        chain.minePendingTransactions();

        expect(chain.addTransaction(tx)).toBe(false);
    });

    it("refuses a nonce that skips ahead or goes back", () => {
        expect(chain.addTransaction(pay(alice, bob, 1, 5))).toBe(false);

        chain.addTransaction(pay(alice, bob, 1));
        expect(chain.addTransaction(pay(alice, bob, 1, 0))).toBe(false);
    });

    it("the nonce is per sender: Bob starts at 0 even if Alice is at 3", () => {
        chain.addTransaction(pay(alice, bob, 1));
        chain.addTransaction(pay(alice, bob, 1));
        chain.addTransaction(pay(alice, bob, 1));

        expect(chain.getNextNonce(alice.address)).toBe(3);
        expect(chain.getNextNonce(bob.address)).toBe(0);
        expect(chain.addTransaction(pay(bob, alice, 1))).toBe(true);
    });

    it("the nonce is signed: changing it breaks the signature", () => {
        const tx = pay(alice, bob, 10);
        const forged = Object.assign(Object.create(Object.getPrototypeOf(tx)), tx, { nonce: tx.nonce + 1 });

        expect(chain.verifyTransaction(tx)).toBe(true);
        expect(chain.verifyTransaction(forged)).toBe(false);
    });

    it("isChainValid() detects a replayed transaction hidden inside a mined block", () => {
        const tx = pay(alice, bob, 10);

        // An attacker who mines his own block (so the proof of work is fine) and puts the same
        // transaction in it twice: every signature is valid, only the nonce rule catches it.
        const bad = new Block([tx, tx], chain.getLatestBlock()!.hash);
        bad.mine(chain.difficulty);
        chain.blocks.push(bad);

        expect(chain.isChainValid()).toBe(false);
    });

    it("isChainValid() detects a replay of an old block's transaction in a later block", () => {
        const tx = pay(alice, bob, 10);

        chain.addTransaction(tx);
        chain.minePendingTransactions();
        expect(chain.isChainValid()).toBe(true);

        const replay = new Block([tx], chain.getLatestBlock()!.hash);
        replay.mine(chain.difficulty);
        chain.blocks.push(replay);

        expect(chain.isChainValid()).toBe(false);
    });

    it("a normal chain with many transactions in order stays valid", () => {
        for (let i = 0; i < 4; i++) {
            chain.addTransaction(pay(alice, bob, i + 1));
            chain.addTransaction(pay(bob, alice, i + 1));
        }
        while (chain.pendingTransactions.length > 0) chain.minePendingTransactions();

        expect(chain.blocks.length).toBe(1 + 3);
        expect(chain.isChainValid()).toBe(true);
    });

    it("a fresh chain is valid (genesis block is mined)", () => {
        expect(chain.isChainValid()).toBe(true);
    });
});
