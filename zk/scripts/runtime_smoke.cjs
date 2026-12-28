const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const snarkjs = require('snarkjs');
const { commitment } = require('./commitment_reference');

const root = path.resolve(__dirname, '..');
const artifacts = path.join(root, 'artifacts/product-setup-v2');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'carbonchain-zk-'));

async function main() {
  const valueScaled = 24000000n;
  const thresholdScaled = 25000000n;
  const saltField = BigInt('0x' + crypto.randomBytes(31).toString('hex'));
  const manifestDigest = 'sha256:' + '11'.repeat(32);
  const c = await commitment({ manifestDigest, valueScaled, saltField });
  const input = {
    commitment: c.commitment.toString(), manifestHi128: c.manifestHi128.toString(),
    manifestLo128: c.manifestLo128.toString(), thresholdScaled: thresholdScaled.toString(),
    valueScaled: valueScaled.toString(), saltField: saltField.toString(),
  };
  const inputPath = path.join(tmp, 'input.json');
  const proofPath = path.join(tmp, 'proof.json');
  const publicPath = path.join(tmp, 'public.json');
  fs.writeFileSync(inputPath, JSON.stringify(input));
  await snarkjs.groth16.fullProve(input,
    path.join(artifacts, 'carbon_intensity_lte_v1_js/carbon_intensity_lte_v1.wasm'),
    path.join(artifacts, 'carbon_intensity_lte_v1_final.zkey'))
    .then(({ proof, publicSignals }) => {
      fs.writeFileSync(proofPath, JSON.stringify(proof));
      fs.writeFileSync(publicPath, JSON.stringify(publicSignals));
    });
  const proof = JSON.parse(fs.readFileSync(proofPath));
  const publicSignals = JSON.parse(fs.readFileSync(publicPath));
  const vk = JSON.parse(fs.readFileSync(path.join(artifacts, 'verification_key.json')));
  const verified = await snarkjs.groth16.verify(vk, publicSignals, proof);
  if (!verified) throw new Error('runtime proof verification failed');
  console.log(JSON.stringify({ node: process.version, snarkjsLoaded: true, fullprove: true, verify: true }));
}

main().then(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
  process.exit(0);
}).catch(error => {
  fs.rmSync(tmp, { recursive: true, force: true });
  console.error(error);
  process.exit(1);
});
