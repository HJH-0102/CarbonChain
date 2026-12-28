const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { performance } = require('perf_hooks');
const { commitment, randomSaltField } = require('./commitment_reference');

const root = path.resolve(__dirname, '..');
const art = path.join(root, 'artifacts');
const priv = path.join(root, 'fixtures-private');
const snarkjs = path.join(root, 'node_modules', 'snarkjs', 'build', 'cli.cjs');
const circom2 = path.join(root, 'node_modules', 'circom2', 'cli.js');
const wasm = path.join(art, 'carbon_intensity_lte_v1_js', 'carbon_intensity_lte_v1.wasm');
const r1cs = path.join(art, 'carbon_intensity_lte_v1.r1cs');
const zkey = path.join(art, 'carbon_intensity_lte_v1_final.zkey');
const ptau = path.join(art, 'powersOfTau28_hez_final_15.ptau');
const vk = path.join(art, 'verification_key.json');

const manifestDigest = 'sha256:ad2bea25aba4b05af6128bef6dc21ed33925f466c2c58271a81bb2dc7dfa3067';
const thresholdScaled = 25000000n;
const sourceValueText = process.env.CARBONCHAIN_ZK_VALUE_SCALED;
if (!sourceValueText || /^\d+$/.test(sourceValueText) === false) {
  throw new Error('CARBONCHAIN_ZK_VALUE_SCALED must be supplied through the private runtime environment');
}
const sourceValues = { real: BigInt(sourceValueText), boundary: thresholdScaled, above: thresholdScaled + 1n };

function writeJson(file, value) { fs.writeFileSync(file, JSON.stringify(value, null, 2)); }
function run(args, options = {}) {
  return execFileSync(process.execPath, [snarkjs, ...args], { cwd: root, stdio: options.stdio || 'pipe', encoding: 'utf8' });
}
function verify(publicFile, proofFile) {
  try { run(['groth16', 'verify', vk, publicFile, proofFile]); return true; } catch { return false; }
}
function inputFor(valueScaled, saltField) {
  return commitment({ manifestDigest, valueScaled, saltField }).then(({ commitment: c, manifestHi128, manifestLo128 }) => ({
    commitment: c.toString(),
    manifestHi128: manifestHi128.toString(),
    manifestLo128: manifestLo128.toString(),
    thresholdScaled: thresholdScaled.toString(),
    valueScaled: valueScaled.toString(),
    saltField: saltField.toString(),
  }));
}
async function main() {
  fs.mkdirSync(art, { recursive: true });
  fs.mkdirSync(priv, { recursive: true });
  const realInput = await inputFor(sourceValues.real, randomSaltField());
  const boundaryInput = await inputFor(sourceValues.boundary, randomSaltField());
  writeJson(path.join(priv, 'real-input.json'), realInput);
  writeJson(path.join(priv, 'boundary-input.json'), boundaryInput);

  run(['wtns', 'calculate', wasm, path.join(priv, 'real-input.json'), path.join(priv, 'real.wtns')]);
  run(['wtns', 'calculate', wasm, path.join(priv, 'boundary-input.json'), path.join(priv, 'boundary.wtns')]);
  run(['groth16', 'prove', zkey, path.join(priv, 'real.wtns'), path.join(priv, 'proof.json'), path.join(priv, 'public.json')]);
  fs.copyFileSync(path.join(priv, 'proof.json'), path.join(art, 'proof.json'));
  fs.copyFileSync(path.join(priv, 'public.json'), path.join(art, 'public.json'));
  const verifyStart = performance.now();
  const realValid = verify(path.join(art, 'public.json'), path.join(art, 'proof.json'));
  const verifyMs = performance.now() - verifyStart;
  run(['groth16', 'prove', zkey, path.join(priv, 'boundary.wtns'), path.join(priv, 'boundary-proof.json'), path.join(priv, 'boundary-public.json')]);
  const boundaryValid = verify(path.join(priv, 'boundary-public.json'), path.join(priv, 'boundary-proof.json'));

  const tamperedCommitment = JSON.parse(fs.readFileSync(path.join(art, 'public.json')));
  tamperedCommitment[0] = (BigInt(tamperedCommitment[0]) + 1n).toString();
  writeJson(path.join(priv, 'tamper-commitment-public.json'), tamperedCommitment);
  const commitmentTamper = !verify(path.join(priv, 'tamper-commitment-public.json'), path.join(art, 'proof.json'));

  const tamperedThreshold = JSON.parse(fs.readFileSync(path.join(art, 'public.json')));
  tamperedThreshold[3] = '25000001';
  writeJson(path.join(priv, 'tamper-threshold-public.json'), tamperedThreshold);
  const thresholdTamper = !verify(path.join(priv, 'tamper-threshold-public.json'), path.join(art, 'proof.json'));

  const tamperedManifest = JSON.parse(fs.readFileSync(path.join(art, 'public.json')));
  tamperedManifest[1] = (BigInt(tamperedManifest[1]) + 1n).toString();
  writeJson(path.join(priv, 'tamper-manifest-public.json'), tamperedManifest);
  const manifestTamper = !verify(path.join(priv, 'tamper-manifest-public.json'), path.join(art, 'proof.json'));

  const aboveInput = await inputFor(sourceValues.above, randomSaltField());
  writeJson(path.join(priv, 'above-input.json'), aboveInput);
  let aboveRejected = false;
  try { run(['wtns', 'calculate', wasm, path.join(priv, 'above-input.json'), path.join(priv, 'above.wtns')]); } catch { aboveRejected = true; }

  const proveStart = performance.now();
  run(['groth16', 'prove', zkey, path.join(priv, 'real.wtns'), path.join(priv, 'proof-timed.json'), path.join(priv, 'public-timed.json')]);
  const proveMs = performance.now() - proveStart;

  const result = { realValid, boundaryValid, aboveRejected, commitmentTamper, thresholdTamper, manifestTamper, proveMs: Math.round(proveMs), verifyMs: Math.round(verifyMs) };
  writeJson(path.join(art, 'zk-a-test-result.json'), result);
  console.log(JSON.stringify(result, null, 2));
}
main().catch((error) => { console.error(error.message); process.exit(1); });
