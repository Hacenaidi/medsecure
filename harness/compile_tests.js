const solc=require('solc'),fs=require('fs'),path=require('path');
const root=path.resolve(__dirname,'..');
const srcs={};
for (const f of ['test/Vulnerable.t.sol','test/Securise.t.sol','src/MedSecure_vulnerable.sol','src/MedSecure_Securise.sol','src/MedSecure_Attaquant.sol']) srcs[f]={content:fs.readFileSync(path.join(root,f),'utf8')};
function imp(p){ // forge-std/... from node_modules
  const cands=[path.join(__dirname,'stubs',p), path.join(root,p)];
  for(const c of cands) if(fs.existsSync(c)&&fs.statSync(c).isFile()) return {contents:fs.readFileSync(c,'utf8')};
  return {error:'not found '+p};}
const input={language:'Solidity',sources:srcs,settings:{evmVersion:'shanghai',outputSelection:{'*':{'*':['abi']}}}};
const out=JSON.parse(solc.compile(JSON.stringify(input),{import:imp}));
let bad=false;for(const e of out.errors||[]){ if(e.severity==='error'||/test\/|src\//.test(e.formattedMessage.split('\n')[1]||'')){console.log(e.severity,e.formattedMessage);} if(e.severity==='error')bad=true;}
console.log(bad?'COMPILE FAILED':'tests compile OK');
