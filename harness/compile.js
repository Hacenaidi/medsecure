const solc = require('solc'); const fs = require('fs'); const path = require('path');
const root = path.resolve(__dirname, '..');
const files = ['src/MedSecure_vulnerable.sol','src/MedSecure_Securise.sol','src/MedSecure_Attaquant.sol'];
const sources = {}; for (const f of files) sources[f] = { content: fs.readFileSync(path.join(root,f),'utf8') };
const input = { language:'Solidity', sources, settings:{ evmVersion:'shanghai', optimizer:{enabled:true,runs:200}, outputSelection:{'*':{'*':['abi','evm.bytecode.object']}} } };
const out = JSON.parse(solc.compile(JSON.stringify(input)));
let err=false; for (const e of out.errors||[]) { console.log(e.severity, e.formattedMessage); if(e.severity==='error') err=true; }
if (err) process.exit(1);
const res = {}; for (const f of files) for (const [n,c] of Object.entries(out.contracts[f])) res[n]={abi:c.abi,bin:'0x'+c.evm.bytecode.object};
fs.writeFileSync(path.join(__dirname,'build.json'), JSON.stringify(res)); console.log('compiled', Object.keys(res).join(','));
