const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const snarkjs = require('snarkjs');
const { execFileSync } = require('child_process');
const root = path.resolve(__dirname, '..');
const art = path.join(root, 'artifacts/product-setup-v2');
const out = path.join(art, 'acceptance');
const manifestDigest = 'sha256:' + '11'.repeat(32);
const threshold = 25000000n;
const values = { positive: 24000000n, boundary: threshold, above: threshold + 1n };
function commitment(value, salt) { return require('./commitment_reference').commitment({ manifestDigest, valueScaled: value, saltField: salt }); }
function write(name, value) { fs.writeFileSync(path.join(out, name), JSON.stringify(value, null, 2)); }
async function prove(label, value) {
  const salt = BigInt('0x' + crypto.randomBytes(31).toString('hex'));
  const c = await commitment(value, salt);
  const input = { commitment: c.commitment.toString(), manifestHi128: c.manifestHi128.toString(), manifestLo128: c.manifestLo128.toString(), thresholdScaled: threshold.toString(), valueScaled: value.toString(), saltField: salt.toString() };
  write(label + '-input.json', input);
  const cli = path.join(root, 'node_modules/snarkjs/build/cli.cjs');
  execFileSync(process.execPath, [cli, 'groth16', 'fullprove', path.join(out, label + '-input.json'), path.join(art, 'carbon_intensity_lte_v1_js/carbon_intensity_lte_v1.wasm'), path.join(art, 'carbon_intensity_lte_v1_final.zkey'), path.join(out, label + '-proof.json'), path.join(out, label + '-public.json')], { cwd: root, stdio: 'pipe' });
  const proof = JSON.parse(fs.readFileSync(path.join(out, label + '-proof.json')));
  const publicSignals = JSON.parse(fs.readFileSync(path.join(out, label + '-public.json')));
  const verified = await snarkjs.groth16.verify(JSON.parse(fs.readFileSync(path.join(art, 'verification_key.json'))), publicSignals, proof);
  return { verified, publicSignals, proof };
}
async function main() {
  fs.mkdirSync(out, { recursive: true });
  const positive = await prove('positive', values.positive);
  const boundary = await prove('boundary', values.boundary);
  const tamper = async (index, value) => { const signals = positive.publicSignals.slice(); signals[index] = value; return !(await snarkjs.groth16.verify(JSON.parse(fs.readFileSync(path.join(art, 'verification_key.json'))), signals, positive.proof)); };
  let aboveRejected = false;
  try { await prove('above', values.above); } catch { aboveRejected = true; }
  const mutatedProof = JSON.parse(JSON.stringify(positive.proof));
  mutatedProof.pi_a[0] = (BigInt(mutatedProof.pi_a[0]) + 1n).toString();
  const result = { positive: positive.verified, boundary: boundary.verified, aboveRejected, tamper: { proof: !(await snarkjs.groth16.verify(JSON.parse(fs.readFileSync(path.join(art, 'verification_key.json'))), positive.publicSignals, mutatedProof)), publicSignal: await tamper(0, (BigInt(positive.publicSignals[0]) + 1n).toString()), manifest: await tamper(1, (BigInt(positive.publicSignals[1]) + 1n).toString()), commitment: await tamper(0, (BigInt(positive.publicSignals[0]) + 1n).toString()), threshold: await tamper(3, '25000001') } };
  write('result.json', result);
  console.log(JSON.stringify(result, null, 2));
  if (!result.positive || !result.boundary || !result.aboveRejected || !Object.values(result.tamper).every(Boolean)) process.exit(1);
}
main().catch(e => { console.error(e); process.exit(1); });
