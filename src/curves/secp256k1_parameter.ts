import { Point } from "./shared_utility";

// y^2 = x^3 + ax + b

const p = (1n << 256n) - (1n << 32n) - 977n;

const a = 0n;
const b = 7n;

const base_G: Point = {
    x: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
    y: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n
};

const order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;

export { p, a, b , base_G, order };
export type { Point };
