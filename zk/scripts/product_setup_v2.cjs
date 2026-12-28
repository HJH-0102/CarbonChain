// Explicit, one-operator product setup ceremony. Never called during deployment.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const available = os.cpus();
os.cpus = () => available.slice(0, 2);
Object.defineProperty(globalThis, 'navigator', { value: { hardwareConcurrency: 2 }, configurable: true });
const { execFileSync } = require('child_process');
const snarkjs = require('snarkjs');
const solc = require('solc');
const { keccak256 } = require('js-sha3');
const root = path.resolve(__dirname, '..');
const art = path.join(root, 'artifacts/product-setup-v2');
const sha = file => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const run = args => execFileSync(process.execPath, args, { cwd: root, stdio: 'pipe', timeout: 600000 });

async function main() {
  if (fs.existsSync(path.join(art, 'carbon_intensity_lte_v1_final.zkey'))) throw Error('Refusing to replace an existing product setup');
  fs.mkdirSync(art, { recursive: true });
  run(['node_modules/circom2/cli.js', 'circuits/carbon_intensity_lte_v1.circom', '--r1cs', '--wasm', '--sym', '--inspect', '-l', 'node_modules', '-o', 'artifacts/product-setup-v2']);
  const r1cs = path.join(art, 'carbon_intensity_lte_v1.r1cs');
  const wasm = path.join(art, 'carbon_intensity_lte_v1_js/carbon_intensity_lte_v1.wasm');
  if (sha(r1cs) !== 'd4cd0042897b6f758029099b7a06ac78d591d28cbec01fe88774e3f2f6656a4e' ||
      sha(wasm) !== 'd64547affc5fa4cdaa3c467a7d4dcef9a1278e87b607dfa8b57b1d33743319ce') throw Error('DESIGN CONFLICT: compiled circuit differs from frozen identity');
  const info = await snarkjs.r1cs.info(r1cs);
  if (info.nConstraints !== 1356 || info.nPubInputs !== 4 || info.nPrvInputs !== 2 || info.nOutputs !== 0) throw Error('DESIGN CONFLICT: signal/constraint structure');
  console.log('CIRCUIT_IDENTITY_PASS constraints=1356 public=4 private=2');
  const ptau = path.join(art, 'product_setup_v2_power11.ptau');
  if (!fs.existsSync(ptau)) {
    const curve = await snarkjs.curves.getCurveFromName('bn128');
    const start = path.join(art, 'tau-initial.ptau');
    const contributed = path.join(art, 'tau-contributed.ptau');
    await snarkjs.powersOfTau.newAccumulator(curve, 11, start);
    await snarkjs.powersOfTau.contribute(start, contributed, 'CarbonChain setup-v2 phase1 operator', crypto.randomBytes(64).toString('hex'));
    await snarkjs.powersOfTau.preparePhase2(contributed, ptau);
    fs.unlinkSync(start);
    fs.unlinkSync(contributed);
  }
  if (!await snarkjs.powersOfTau.verify(ptau)) throw Error('PTAU verification failed');
  console.log('PTAU_VERIFY_PASS');
  const initial = path.join(art, 'initial.zkey');
  const final = path.join(art, 'carbon_intensity_lte_v1_final.zkey');
  await snarkjs.zKey.newZKey(r1cs, ptau, initial);
  // Entropy remains in memory; no command-line argument or log contains it.
  const contribution = await snarkjs.zKey.contribute(initial, final, 'CarbonChain product setup-v2 operator', crypto.randomBytes(64).toString('hex'));
  if (!await snarkjs.zKey.verifyFromR1cs(r1cs, ptau, final)) throw Error('zkey verification failed');
  fs.unlinkSync(initial);
  const vk = await snarkjs.zKey.exportVerificationKey(final);
  fs.writeFileSync(path.join(art, 'verification_key.json'), JSON.stringify(vk, null, 1));
  const template = fs.readFileSync(path.join(root, 'node_modules/snarkjs/templates/verifier_groth16.sol.ejs'), 'utf8');
  const source = await snarkjs.zKey.exportSolidityVerifier(final, { groth16: template });
  fs.writeFileSync(path.join(art, 'Groth16Verifier.sol'), source);
  const input = { language: 'Solidity', sources: { 'Groth16Verifier.sol': { content: source } }, settings: { evmVersion: 'paris', optimizer: { enabled: false }, outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } } };
  const compiled = JSON.parse(solc.compile(JSON.stringify(input)));
  if ((compiled.errors || []).some(e => e.severity === 'error')) throw Error('Verifier compile failed');
  const contract = compiled.contracts['Groth16Verifier.sol'].Groth16Verifier;
  const runtime = contract.evm.deployedBytecode.object;
  const runtimeKeccak = '0x' + keccak256(Buffer.from(runtime, 'hex'));
  fs.writeFileSync(path.join(art, 'verifier-deploy.json'), JSON.stringify({ abi: contract.abi, creationBytecode: '0x' + contract.evm.bytecode.object, runtimeBytecode: '0x' + runtime, runtimeKeccak }, null, 2) + '\n');
  const manifest = {
    setupId: 'cc-zk-carbon-intensity-lte-v1-groth16-setup-v2', circuitId: 'cc-zk-carbon-intensity-lte-v1', predicateId: 'CC-ZK-CARBON-INTENSITY-LTE-25-v1',
    createdAt: new Date().toISOString(), ceremony: 'documented product Groth16 setup ceremony', operators: 1,
    transcriptIdentity: 'sha256:' + sha(final),
    toolchain: { node: process.version, circom: '2.2.3', circom2: '0.2.23', snarkjs: '0.7.6', circomlib: '2.0.5', solc: solc.version() },
    constraintCount: info.nConstraints, r1csSha256: sha(r1cs), wasmSha256: sha(wasm), ptauSha256: sha(ptau),
    ptauProvenance: { source: 'new local product ceremony; one operator; OS CSPRNG contribution', power: 11, verification: 'PASS', reusedLegacyPtau: false },
    provingKeySha256: sha(final), verificationKeySha256: sha(path.join(art, 'verification_key.json')), verifierSourceSha256: sha(path.join(art, 'Groth16Verifier.sol')), verifierRuntimeKeccak: runtimeKeccak,
    publicSignals: ['commitment', 'manifestHi128', 'manifestLo128', 'thresholdScaled'], privateSignals: ['valueScaled', 'saltField'],
    thresholdScaled: 25000000, scale: 1000000, sourcePath: '/results/carbon-intensity', proofSystem: 'Groth16', curve: 'BN254', zkeyVerify: 'PASS', vkExport: 'PASS',
  };
  fs.writeFileSync(path.join(root, 'artifacts/CarbonChainZKProductSetupV2.json'), JSON.stringify(manifest, null, 2) + '\n');
  console.log(JSON.stringify(manifest, null, 2));
  process.exit(0);
}
main().catch(e => { console.error(e.message); process.exit(1); });
