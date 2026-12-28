const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { commitment } = require('./commitment_reference');

const root = path.resolve(__dirname, '..');
const art = path.join(root, 'artifacts');
const priv = path.join(root, 'fixtures-private');
const snarkjs = path.join(root, 'node_modules', 'snarkjs', 'build', 'cli.cjs');
const wasm = path.join(art, 'carbon_intensity_lte_v1_js', 'carbon_intensity_lte_v1.wasm');
const zkey = path.join(art, 'carbon_intensity_lte_v1_final.zkey');
const membership = JSON.parse(fs.readFileSync(path.join(art, 'zk-b1-source-membership.json')));
const manifestDigest = membership.manifestDigest;
const valueText = process.env.CARBONCHAIN_ZK_VALUE_SCALED;
if (!valueText || /^\d+$/.test(valueText) === false) {
  throw new Error('CARBONCHAIN_ZK_VALUE_SCALED must be supplied through the private runtime environment');
}
const valueScaled = BigInt(valueText);
const thresholdScaled = 25000000n;
const saltField = BigInt('0x' + crypto.randomBytes(31).toString('hex'));
const out = async () => {
  const c = await commitment({ manifestDigest, valueScaled, saltField });
  const input = {
    commitment: c.commitment.toString(),
    manifestHi128: c.manifestHi128.toString(),
    manifestLo128: c.manifestLo128.toString(),
    thresholdScaled: thresholdScaled.toString(),
    valueScaled: valueScaled.toString(),
    saltField: saltField.toString(),
  };
  fs.mkdirSync(priv, { recursive: true });
  fs.writeFileSync(path.join(priv, 'zk-b1-input.json'), JSON.stringify(input, null, 2));
  execFileSync(process.execPath, [snarkjs, 'wtns', 'calculate', wasm,
    path.join(priv, 'zk-b1-input.json'), path.join(priv, 'zk-b1.wtns')], { cwd: root, stdio: 'inherit' });
  execFileSync(process.execPath, [snarkjs, 'groth16', 'prove', zkey,
    path.join(priv, 'zk-b1.wtns'), path.join(priv, 'zk-b1-proof.json'),
    path.join(priv, 'zk-b1-public.json')], { cwd: root, stdio: 'inherit' });
  fs.copyFileSync(path.join(priv, 'zk-b1-proof.json'), path.join(art, 'zk-b1-proof.json'));
  fs.copyFileSync(path.join(priv, 'zk-b1-public.json'), path.join(art, 'zk-b1-public-signals.json'));
  execFileSync(process.execPath, [snarkjs, 'groth16', 'verify',
    path.join(art, 'verification_key.json'), path.join(art, 'zk-b1-public-signals.json'),
    path.join(art, 'zk-b1-proof.json')], { cwd: root, stdio: 'inherit' });
  console.log(JSON.stringify({ proof: 'PASS', publicSignals: JSON.parse(fs.readFileSync(path.join(art, 'zk-b1-public-signals.json'))) }, null, 2));
};
out().catch((error) => { console.error(error.message); process.exit(1); });
