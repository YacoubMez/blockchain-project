
import { mod, modInverse } from "../math/modular";
import { Point } from "./shared_utility";

// -x^2 + y^2 = 1 + dx^2y^2

const p = (1n << 255n) - 19n;

const d = mod(-121665n * modInverse(121666n, p),p);

const L =(1n << 252n) + 27742317777372353535851937790883648493n;

const IDENTITY: Point = {
    x: 0n,
    y: 1n
};


const base_B: Point = {
    x: 15112221349535400772501151409588531511454012693041857206046113283949847762202n,

    y: 46316835694926478169428394003475163141307993866256225615783033603165251855960n
};



export { p, d, L , IDENTITY , base_B };
