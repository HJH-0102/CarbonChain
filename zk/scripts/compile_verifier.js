const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const solc = require('solc');

const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'artifacts', 'CarbonZKCarbonIntensityVerifierV1.sol'), 'utf8');
const input = {
  language: 'Solidity',
  sources: { 'CarbonZKCarbonIntensityVerifierV1.sol': { content: source } },
  settings: { optimizer: { enabled: false }, outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } },
};
const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((e) => e.severity === 'error');
if (errors.length) { console.error(errors.map((e) => e.formattedMessage).join('\n')); process.exit(1); }
const contract = output.contracts['CarbonZKCarbonIntensityVerifierV1.sol'].CarbonZKCarbonIntensityVerifierV1;
const digest = (hex) => `sha256:${crypto.createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex')}`;
const result = { solcVersion: solc.version(), creationBytecodeSha256: digest(contract.evm.bytecode.object), runtimeBytecodeSha256: digest(contract.evm.deployedBytecode.object), abiEntries: contract.abi.length };
fs.writeFileSync(path.join(root, 'artifacts', 'solidity-compile.json'), JSON.stringify(result, null, 2));
console.log(JSON.stringify(result, null, 2));
