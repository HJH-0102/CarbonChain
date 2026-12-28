pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template CarbonIntensityLteV1() {
    signal input commitment;
    signal input manifestHi128;
    signal input manifestLo128;
    signal input thresholdScaled;

    signal input valueScaled;
    signal input saltField;

    var DOMAIN_FIELD = 1672622716164957532519819476307308959085599851110959940500684076706809689910;
    var PATH_FIELD = 11319696880711285503082183306345745327847014347086025369818878674970422764578;

    component valueBits = Num2Bits(64);
    component thresholdBits = Num2Bits(64);
    valueBits.in <== valueScaled;
    thresholdBits.in <== thresholdScaled;

    signal valueAccum[65];
    signal thresholdAccum[65];
    valueAccum[0] <== 0;
    thresholdAccum[0] <== 0;
    for (var i = 0; i < 64; i++) {
        valueAccum[i + 1] <== valueAccum[i] + valueBits.out[i] * (2 ** i);
        thresholdAccum[i + 1] <== thresholdAccum[i] + thresholdBits.out[i] * (2 ** i);
    }
    valueAccum[64] === valueScaled;
    thresholdAccum[64] === thresholdScaled;

    signal delta;
    delta <== thresholdScaled - valueScaled + 18446744073709551616;
    component deltaBits = Num2Bits(65);
    deltaBits.in <== delta;
    signal deltaAccum[66];
    deltaAccum[0] <== 0;
    for (var j = 0; j < 65; j++) {
        deltaAccum[j + 1] <== deltaAccum[j] + deltaBits.out[j] * (2 ** j);
    }
    deltaAccum[65] === delta;
    deltaBits.out[64] === 1;

    component hash = Poseidon(6);
    hash.inputs[0] <== DOMAIN_FIELD;
    hash.inputs[1] <== PATH_FIELD;
    hash.inputs[2] <== manifestHi128;
    hash.inputs[3] <== manifestLo128;
    hash.inputs[4] <== valueScaled;
    hash.inputs[5] <== saltField;

    commitment === hash.out;
}

component main {public [commitment, manifestHi128, manifestLo128, thresholdScaled]} = CarbonIntensityLteV1();
