const crypto = require('crypto');
const { keccak256 } = require('js-sha3');
const { buildPoseidon } = require('circomlibjs');

const FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const DOMAIN_TEXT = 'CarbonChain:ZKCarbonIntensityCommitment:v1';
const PATH_TEXT = '/results/carbon-intensity';

function fieldKeccak(text) {
  return BigInt(`0x${keccak256(Buffer.from(text.normalize('NFC'), 'utf8'))}`) % FR;
}

function splitManifest(hexDigest) {
  const hex = hexDigest.replace(/^sha256:/, '');
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error('manifest digest must be 32 bytes');
  return {
    manifestHi128: BigInt(`0x${hex.slice(0, 32)}`),
    manifestLo128: BigInt(`0x${hex.slice(32)}`),
  };
}

async function commitment({ manifestDigest, valueScaled, saltField }) {
  const poseidon = await buildPoseidon();
  const { manifestHi128, manifestLo128 } = splitManifest(manifestDigest);
  const result = poseidon([
    fieldKeccak(DOMAIN_TEXT),
    fieldKeccak(PATH_TEXT),
    manifestHi128,
    manifestLo128,
    BigInt(valueScaled),
    BigInt(saltField),
  ]);
  return {
    commitment: BigInt(poseidon.F.toString(result)),
    manifestHi128,
    manifestLo128,
    domainField: fieldKeccak(DOMAIN_TEXT),
    pathField: fieldKeccak(PATH_TEXT),
  };
}

function randomSaltField() {
  return BigInt(`0x${crypto.randomBytes(31).toString('hex')}`);
}

module.exports = { FR, DOMAIN_TEXT, PATH_TEXT, commitment, splitManifest, randomSaltField };
