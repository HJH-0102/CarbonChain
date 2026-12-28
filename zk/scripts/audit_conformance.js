const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { commitment, randomSaltField } = require('./commitment_reference');

const root = path.resolve(__dirname, '..');
const wasm = path.join(root, 'artifacts', 'carbon_intensity_lte_v1_js', 'carbon_intensity_lte_v1.wasm');
const inputDir = path.join(root, 'fixtures-private', 'audit');
const manifestDigest = 'sha256:ad2bea25aba4b05af6128bef6dc21ed33925f466c2c58271a81bb2dc7dfa3067';
const max64 = (1n << 64n) - 1n;

function calc(file, witness) {
  try {
    execFileSync(process.execPath, [path.join(root, 'node_modules', 'snarkjs', 'build', 'cli.cjs'), 'wtns', 'calculate', wasm, file, witness], { stdio: 'ignore' });
    return true;
  } catch { return false; }
}
async function make(name, valueScaled, thresholdScaled) {
  const saltField = randomSaltField();
  const c = await commitment({ manifestDigest, valueScaled, saltField });
  const file = path.join(inputDir, `${name}.json`);
  const witness = path.join(inputDir, `${name}.wtns`);
  fs.writeFileSync(file, JSON.stringify({ commitment: c.commitment.toString(), manifestHi128: c.manifestHi128.toString(), manifestLo128: c.manifestLo128.toString(), thresholdScaled: thresholdScaled.toString(), valueScaled: valueScaled.toString(), saltField: saltField.toString() }));
  return calc(file, witness);
}
async function main() {
  fs.mkdirSync(inputDir, { recursive: true });
  const result = {
    maxValueMaxThresholdAccepted: await make('max-max', max64, max64),
    valueOverflowRejected: !(await make('value-overflow', 1n << 64n, max64)),
    thresholdOverflowRejected: !(await make('threshold-overflow', 0n, 1n << 64n)),
    reversedBoundaryRejected: !(await make('reversed-boundary', max64, max64 - 1n)),
  };
  console.log(JSON.stringify(result));
}
main().catch(() => process.exit(1));
