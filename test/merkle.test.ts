import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";

import { Block } from "../src/blockchain/block";
import { Transaction } from "../src/blockchain/transaction";
import { createWallet } from "../src/blockchain/wallet";
import { createEdDSAProvider } from "../src/blockchain/eddsa_provider";

const sha = (...parts: (string | Buffer)[]): string => {
    const h = createHash("sha256");
    for (const p of parts) h.update(p);
    return h.digest("hex");
};

describe("Merkle root", () => {
    // EdDSA wallet: fast enough, and the Merkle code does not depend on the scheme
    const wallet = createWallet(createEdDSAProvider());
    const mk = (n: number) => new Transaction(wallet, "ab".repeat(32), n + 1, n);
    const [t1, t2, t3, t4] = [mk(0), mk(1), mk(2), mk(3)];
    const root = (txs: Transaction[]) => new Block(txs, "0".repeat(64)).merkleRoot;

    const leaf = (t: Transaction) => sha(Buffer.from([0x00]), t.getMessage(), t.signature);
    const node = (a: string, b: string) => sha(Buffer.from([0x01]), Buffer.from(a, "hex"), Buffer.from(b, "hex"));

    it("matches an independent computation for 1, 2, 3 and 4 transactions", () => {
        expect(root([t1])).toBe(leaf(t1));
        expect(root([t1, t2])).toBe(node(leaf(t1), leaf(t2)));
        expect(root([t1, t2, t3])).toBe(node(node(leaf(t1), leaf(t2)), leaf(t3)));
        expect(root([t1, t2, t3, t4])).toBe(node(node(leaf(t1), leaf(t2)), node(leaf(t3), leaf(t4))));
    });

    it("[t1, t2, t3] and [t1, t2, t3, t3] no longer have the same root", () => {
        expect(root([t1, t2, t3])).not.toBe(root([t1, t2, t3, t3]));
    });

    it("[t1] and [t1, t1] have different roots too", () => {
        expect(root([t1])).not.toBe(root([t1, t1]));
    });

    it("the order of the transactions matters", () => {
        expect(root([t1, t2])).not.toBe(root([t2, t1]));
    });

    it("a leaf cannot be passed off as an inner node (domain separation)", () => {
        // The root of [t1, t2] is an inner node. A block holding ONE fake leaf whose hash
        // equals that inner node would have the same root without the 0x00 / 0x01 prefixes.
        const inner = node(leaf(t1), leaf(t2));
        expect(inner).not.toBe(sha(inner));
        expect(leaf(t1)).not.toBe(sha(t1.getMessage(), t1.signature));
    });

    it("an empty block keeps the hash of the empty string", () => {
        expect(root([])).toBe(sha(""));
    });
});
