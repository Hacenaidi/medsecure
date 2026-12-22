// Harnais de vérification SANS Foundry : exécute les mêmes scénarios (attaque avant/après, usages légitimes)
// sur une EVM en mémoire (ganache) avec les contrats compilés par solc 0.8.20.
const ganache = require('ganache'); const { ethers } = require('ethers'); const assert = require('assert');
const B = require('./build.json');
const R = { Aucun:0, Patient:1, Medecin:2, Pharmacie:3, Laboratoire:4, Radiologie:5, Hopital:6, Assurance:7 };
const SECRET = 'Diagnostic: VIH negatif';
const results = []; let provider, S;

async function deploy(name, signer, ...args) {
  const f = new ethers.ContractFactory(B[name].abi, B[name].bin, signer);
  const c = await f.deploy(...args); await c.waitForDeployment(); return c;
}
const sel = (c, n) => c.interface.getError(n).selector;
async function reverts(p, c, errName) {
  let err = null;
  try { const r = await p; if (r && typeof r.wait === 'function') await r.wait(); } catch (e) { err = e; }
  if (!err) assert.fail("aucun revert (l'attaque a réussi)");
  const extract = (e) => { let d = e.data; if (typeof d !== 'string' || !d) { const x = e.info && e.info.error && e.info.error.data; d = (x && (x.result || (typeof x === 'string' ? x : ''))) || ''; } return d; };
  let data = extract(err);
  if (!data && err.receipt) {               // tx minée en échec : on rejoue en eth_call (bloc précédent) pour lire l'erreur
    const t = await provider.getTransaction(err.receipt.hash);
    try { await provider.call({ from: t.from, to: t.to, data: t.data, blockTag: err.receipt.blockNumber - 1 }); } catch (e2) { data = extract(e2); }
  }
  if (errName) assert.ok(typeof data === 'string' && data.startsWith(sel(c, errName)), `attendu ${errName}, reçu ${data || err.message}`);
}
async function tx(p) { const t = await p; return t.wait(); }

async function fresh(kind) {
  const [admin, patient, medecin, pharmacie, assureur, curieux, outsider] = S;
  const cible = await deploy(kind === 'vuln' ? 'MedSecure' : 'MedSecure_Securise', admin);
  const att = await deploy('MedSecure_Attaquant', outsider, await cible.getAddress());
  await tx(cible.connect(admin).enregistrerActeur(medecin.address, 'Dr Legit', R.Medecin));
  if (kind === 'sec') {
    await tx(cible.connect(admin).enregistrerActeur(pharmacie.address, 'Pharmacie', R.Pharmacie));
    await tx(cible.connect(admin).enregistrerActeur(assureur.address, 'Assurance', R.Assurance));
    await tx(cible.connect(admin).enregistrerActeur(curieux.address, 'Labo Curieux', R.Laboratoire));
  }
  await tx(cible.connect(patient).creerDossier(kind === 'vuln' ? 'Alice Martin' : 'pseudo-alice'));
  await tx(cible.connect(patient).accorderAcces(medecin.address));
  await tx(cible.connect(medecin).ajouterDocument(patient.address, 'Analyse sang', kind === 'vuln' ? SECRET : 'ipfs://chiffre'));
  return { cible, att, admin, patient, medecin, pharmacie, assureur, curieux, outsider, attAddr: await att.getAddress() };
}
const base = (p) => BigInt(ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['address','uint256'], [p, 2])));
const slotHex = (n) => ethers.toBeHex(n, 32);
const store = async (addr, slot) => BigInt(await provider.getStorage(addr, slot));

function T(group, id, desc, kind, fn) { results.push({ group, id, desc, kind, fn }); }

// ============ ÉTAPE 2 : attaques sur le contrat VULNÉRABLE (doivent RÉUSSIR) ============
T('Etape 2','F1','Auto-proclamation Médecin/Hôpital, auto-vérifié','vuln', async (c) => {
  await tx(c.att.attaqueF1_sAutoProclamerMedecin());
  const a = await c.cible.acteurs(c.attAddr); assert.equal(a.nom, 'Dr Faux'); assert.equal(Number(a.role), R.Medecin); assert.equal(a.estVerifie, true);
  await tx(c.att.attaqueF1_sAutoProclamerHopital()); assert.equal(Number((await c.cible.acteurs(c.attAddr)).role), R.Hopital);
});
T('Etape 2','F2','Lecture du dossier sans autorisation (contenu en clair)','vuln', async (c) => {
  const docs = await c.att.attaqueF2_volerDossier.staticCall(c.patient.address);
  assert.equal(docs.length, 1); assert.equal(docs[0].contenu, SECRET); assert.equal(docs[0].auteur, c.medecin.address);
});
T('Etape 2','F3','Faux document injecté dans le dossier de la victime','vuln', async (c) => {
  await tx(c.att.attaqueF3_fauxDocument(c.patient.address, 'Ordonnance', 'Morphine 500mg x10'));
  const docs = await c.cible.lireDocuments(c.patient.address); assert.equal(docs.length, 2); assert.equal(docs[1].auteur, c.attAddr);
  const fantome = ethers.Wallet.createRandom().address;
  await tx(c.att.attaqueF3_fauxDocument(fantome, 'Spam', 'x')); assert.equal((await c.cible.lireDocuments(fantome)).length, 1);
});
T('Etape 2','F4','Suppression silencieuse de document (trou, auteur effacé)','vuln', async (c) => {
  await tx(c.att.attaqueF4_supprimerDocument(c.patient.address, 0));
  const docs = await c.cible.lireDocuments(c.patient.address);
  assert.equal(docs.length, 1); assert.equal(docs[0].titre, ''); assert.equal(docs[0].contenu, ''); assert.equal(docs[0].auteur, ethers.ZeroAddress);
});
T('Etape 2','F5','Suppression du dossier + autorisation fantôme résiduelle','vuln', async (c) => {
  const slotAcces = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['address','uint256'], [c.medecin.address, base(c.patient.address) + 3n]));
  const addr = await c.cible.getAddress();
  assert.equal(await store(addr, slotAcces), 1n);
  await tx(c.att.attaqueF5_supprimerDossier(c.patient.address));
  const d = await c.cible.dossiers(c.patient.address); assert.equal(d[0], ''); assert.equal(d[1], ethers.ZeroAddress);
  assert.equal((await c.cible.lireDocuments(c.patient.address)).length, 0);
  assert.equal(await store(addr, slotAcces), 1n, 'autorisation fantôme');
});
T('Etape 2','F6','Dé-vérification d\'un médecin légitime / auto-vérification','vuln', async (c) => {
  await tx(c.att.attaqueF6_modifierVerification(c.medecin.address, false)); assert.equal((await c.cible.acteurs(c.medecin.address)).estVerifie, false);
  await tx(c.att.attaqueF6_modifierVerification(c.attAddr, true)); assert.equal((await c.cible.acteurs(c.attAddr)).estVerifie, true);
});
T('Etape 2','F7','Prise de contrôle de l\'administration','vuln', async (c) => {
  assert.equal(await c.cible.administrateur(), c.admin.address);
  await tx(c.att.attaqueF7_prendreAdministration()); assert.equal(await c.cible.administrateur(), c.attAddr);
});
T('Etape 2','F8','Écrasement du dossier (aucun contrôle d\'existence)','vuln', async (c) => {
  await tx(c.att.preparerDossier('Nom initial')); await tx(c.att.attaqueF8_creerDossier('Nom ecrase'));
  assert.equal((await c.cible.dossiers(c.attAddr))[0], 'Nom ecrase');
});
T('Etape 2','F9','Accès à adresse inconnue / zéro / doublon ; retrait laisse la liste','vuln', async (c) => {
  const addr = await c.cible.getAddress(); const inconnu = '0x000000000000000000000000000000000000bEEF';
  const rc = await tx(c.cible.connect(c.patient).accorderAcces(inconnu));
  const ev = c.cible.interface.parseLog(rc.logs[0]); assert.equal(Number(ev.args.role), R.Aucun);
  await tx(c.cible.connect(c.patient).accorderAcces(ethers.ZeroAddress)); await tx(c.cible.connect(c.patient).accorderAcces(c.medecin.address));
  assert.equal(await store(addr, slotHex(base(c.patient.address) + 4n)), 4n);
  await tx(c.cible.connect(c.patient).retirerAcces(c.medecin.address));
  assert.equal(await store(addr, slotHex(base(c.patient.address) + 4n)), 4n, 'liste inchangée après retrait');
});
T('Etape 2','F10','Aucun événement émis lors d\'une lecture (pas d\'historique)','vuln', async (c) => {
  // lireDocuments est `view` : aucune écriture, donc aucun log possible (même en l'envoyant comme transaction)
  const tr = await c.curieux.sendTransaction({ to: await c.cible.getAddress(), data: c.cible.interface.encodeFunctionData('lireDocuments', [c.patient.address]) });
  const r2 = await tr.wait(); assert.equal(r2.logs.length, 0);
});
T('Etape 2','F11','Contenu médical lisible en clair dans le storage public','vuln', async (c) => {
  const addr = await c.cible.getAddress();
  const elem0 = BigInt(ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['uint256'], [base(c.patient.address) + 2n])));
  const raw = await provider.getStorage(addr, slotHex(elem0 + 1n));
  const txt = ethers.toUtf8String(ethers.getBytes(raw).slice(0, SECRET.length)); assert.equal(txt, SECRET);
});

// ============ ÉTAPE 4 : mêmes attaques sur la version SÉCURISÉE (doivent ÉCHOUER) ============
T('Etape 4','F1','Auto-proclamation bloquée','sec', async (c) => {
  await reverts(c.att.attaqueF1_sAutoProclamerMedecin(), c.cible, 'NonAdmin'); await reverts(c.att.attaqueF1_sAutoProclamerHopital(), c.cible, 'NonAdmin');
  assert.equal(Number((await c.cible.acteurs(c.attAddr)).role), R.Aucun);
});
T('Etape 4','F2','Lecture sans autorisation bloquée (aussi pour un acteur vérifié non autorisé)','sec', async (c) => {
  await reverts(c.att.attaqueF2_volerDossier.staticCall(c.patient.address), c.cible, 'AccesNonAutorise');
  await reverts(c.cible.connect(c.curieux).lireDocuments.staticCall(c.patient.address), c.cible, 'AccesNonAutorise');
});
T('Etape 4','F3','Faux document bloqué (non-acteur, non autorisé, dossier inexistant)','sec', async (c) => {
  await reverts(c.att.attaqueF3_fauxDocument(c.patient.address, 'Ordonnance', 'Morphine'), c.cible, 'ActeurNonVerifie');
  await reverts(c.att.attaqueF3_fauxDocument(ethers.Wallet.createRandom().address, 'x', 'y'), c.cible, 'DossierInexistant');
  await reverts(c.cible.connect(c.curieux).ajouterDocument(c.patient.address, 'Faux', 'c'), c.cible, 'AccesNonAutorise');
});
T('Etape 4','F4','Suppression de document impossible pour tous','sec', async (c) => {
  await reverts(c.att.attaqueF4_supprimerDocument(c.patient.address, 0), c.cible, 'DocumentsImmuables');
  await reverts(c.cible.connect(c.medecin).supprimerDocument(c.patient.address, 0), c.cible, 'DocumentsImmuables');
  await reverts(c.cible.connect(c.patient).supprimerDocument(c.patient.address, 0), c.cible, 'DocumentsImmuables');
  assert.equal((await c.cible.connect(c.patient).lireDocuments.staticCall(c.patient.address)).length, 1);
});
T('Etape 4','F5','Suppression de dossier impossible (même admin)','sec', async (c) => {
  await reverts(c.att.attaqueF5_supprimerDossier(c.patient.address), c.cible, 'DossierNonSupprimable');
  await reverts(c.cible.connect(c.admin).supprimerDossier(c.patient.address), c.cible, 'DossierNonSupprimable');
  assert.equal(await c.cible.dossierExiste(c.patient.address), true);
});
T('Etape 4','F6','Modification de vérification réservée à l\'admin','sec', async (c) => {
  await reverts(c.att.attaqueF6_modifierVerification(c.medecin.address, false), c.cible, 'NonAdmin');
  assert.equal((await c.cible.acteurs(c.medecin.address)).estVerifie, true);
});
T('Etape 4','F7','Prise d\'administration bloquée','sec', async (c) => {
  await reverts(c.att.attaqueF7_prendreAdministration(), c.cible, 'NonAdmin'); assert.equal(await c.cible.administrateur(), c.admin.address);
});
T('Etape 4','F8','Écrasement de dossier bloqué','sec', async (c) => {
  await tx(c.att.preparerDossier('Nom initial')); await reverts(c.att.attaqueF8_creerDossier('Nom ecrase'), c.cible, 'DossierDejaCree');
});
T('Etape 4','F9','Accès à adresse non enregistrée / zéro / doublon / sans dossier bloqués','sec', async (c) => {
  await tx(c.att.preparerDossier('pseudo-eve'));
  await reverts(c.att.attaqueF9_accorderAcces(ethers.getAddress('0x000000000000000000000000000000000000bEEF')), c.cible, 'ActeurNonVerifie');
  await reverts(c.att.attaqueF9_accorderAcces(ethers.ZeroAddress), c.cible, 'AdresseInvalide');
  await reverts(c.cible.connect(c.patient).accorderAcces(c.medecin.address), c.cible, 'DejaAutorise');
});
T('Etape 4','F10/F11','Lecture légitime journalisée ; contenu stocké = chiffré/CID','sec', async (c) => {
  const tr = await c.medecin.sendTransaction({ to: await c.cible.getAddress(), data: c.cible.interface.encodeFunctionData('lireDocuments', [c.patient.address]) });
  const rc = await tr.wait(); const ev = c.cible.interface.parseLog(rc.logs[0]); assert.equal(ev.name, 'DossierConsulte');
  const h = await c.cible.connect(c.patient).historiqueAcces(); assert.equal(h.length, 1); assert.equal(h[0].acteur, c.medecin.address);
});

// ============ ÉTAPE 4 : usages légitimes ============
T('Legit','L1','Patient lit son dossier sans journal ; historique réservé au patient','sec', async (c) => {
  assert.equal((await c.cible.connect(c.patient).lireDocuments.staticCall(c.patient.address)).length, 1);
  assert.equal((await c.cible.connect(c.patient).historiqueAcces()).length, 0);
  await reverts(c.cible.connect(c.medecin).historiqueAcces(), c.cible, 'DossierInexistant');
});
T('Legit','L2','Pharmacie autorisée ajoute et lit','sec', async (c) => {
  await tx(c.cible.connect(c.patient).accorderAcces(c.pharmacie.address));
  await tx(c.cible.connect(c.pharmacie).ajouterDocument(c.patient.address, 'Delivrance', 'ipfs://2'));
  assert.equal((await c.cible.connect(c.pharmacie).lireDocuments.staticCall(c.patient.address)).length, 2);
});
T('Legit','L3','Révocation effective (lecture ET écriture)','sec', async (c) => {
  await tx(c.cible.connect(c.patient).retirerAcces(c.medecin.address));
  await reverts(c.cible.connect(c.medecin).lireDocuments.staticCall(c.patient.address), c.cible, 'AccesNonAutorise');
  await reverts(c.cible.connect(c.medecin).ajouterDocument(c.patient.address, 't', 'c'), c.cible, 'AccesNonAutorise');
  assert.equal((await c.cible.connect(c.patient).mesAutorisations()).length, 0);
});
T('Legit','L4','Retrait swap-and-pop cohérent','sec', async (c) => {
  const p = c.cible.connect(c.patient);
  await tx(p.accorderAcces(c.pharmacie.address)); await tx(p.accorderAcces(c.assureur.address));
  await tx(p.retirerAcces(c.medecin.address));
  let l = await p.mesAutorisations(); assert.deepEqual([...l], [c.assureur.address, c.pharmacie.address]);
  await tx(p.retirerAcces(c.assureur.address)); l = await p.mesAutorisations(); assert.deepEqual([...l], [c.pharmacie.address]);
});
T('Legit','L5','Acteur dé-vérifié bloqué puis rétabli','sec', async (c) => {
  await tx(c.cible.connect(c.admin).modifierVerification(c.medecin.address, false));
  await reverts(c.cible.connect(c.medecin).lireDocuments.staticCall(c.patient.address), c.cible, 'AccesNonAutorise');
  await reverts(c.cible.connect(c.medecin).ajouterDocument(c.patient.address, 't', 'c'), c.cible, 'ActeurNonVerifie');
  await tx(c.cible.connect(c.admin).modifierVerification(c.medecin.address, true));
  assert.equal((await c.cible.connect(c.medecin).lireDocuments.staticCall(c.patient.address)).length, 1);
});
T('Legit','L6','Assureur lit (si autorisé) mais n\'ajoute pas','sec', async (c) => {
  await tx(c.cible.connect(c.patient).accorderAcces(c.assureur.address));
  assert.equal((await c.cible.connect(c.assureur).lireDocuments.staticCall(c.patient.address)).length, 1);
  await reverts(c.cible.connect(c.assureur).ajouterDocument(c.patient.address, 'Faux', 'c'), c.cible, 'RoleInvalide');
});
T('Legit','L7','Transfert d\'administration en deux étapes','sec', async (c) => {
  await tx(c.cible.connect(c.admin).transfererAdministration(c.curieux.address));
  assert.equal(await c.cible.administrateur(), c.admin.address);
  await reverts(c.cible.connect(c.outsider).accepterAdministration(), c.cible, 'NonAdminEnAttente');
  await tx(c.cible.connect(c.curieux).accepterAdministration()); assert.equal(await c.cible.administrateur(), c.curieux.address);
  await reverts(c.cible.connect(c.admin).enregistrerActeur(c.outsider.address, 'x', R.Medecin), c.cible, 'NonAdmin');
});
T('Legit','L8','Validation : rôles et chaînes invalides rejetés','sec', async (c) => {
  const a = c.cible.connect(c.admin);
  await reverts(a.enregistrerActeur(c.outsider.address, 'n', R.Patient), c.cible, 'RoleInvalide');
  await reverts(a.enregistrerActeur(c.outsider.address, 'n', R.Aucun), c.cible, 'RoleInvalide');
  await reverts(a.enregistrerActeur(ethers.ZeroAddress, 'n', R.Medecin), c.cible, 'AdresseInvalide');
  await reverts(a.enregistrerActeur(c.outsider.address, '', R.Medecin), c.cible, 'ChaineInvalide');
  await reverts(c.cible.connect(c.medecin).ajouterDocument(c.patient.address, '', 'c'), c.cible, 'ChaineInvalide');
});
T('Legit','L9','Limite de 50 autorisations (anti-DoS)','sec', async (c) => {
  for (let i = 1; i <= 49; i++) { const a = ethers.getAddress('0x' + (0x1000 + i).toString(16).padStart(40, '0'));
    await tx(c.cible.connect(c.admin).enregistrerActeur(a, 'acteur', R.Medecin)); await tx(c.cible.connect(c.patient).accorderAcces(a)); }
  assert.equal((await c.cible.connect(c.patient).mesAutorisations()).length, 50);
  const extra = '0x0000000000000000000000000000000000009999';
  await tx(c.cible.connect(c.admin).enregistrerActeur(extra, 'trop', R.Medecin));
  await reverts(c.cible.connect(c.patient).accorderAcces(extra), c.cible, 'LimiteAutorisations');
});
T('Legit','FZ','Fuzz (200 appelants aléatoires) : lecture / écriture / enregistrement / suppression refusés','sec', async (c) => {
  const lecteursAutorises = new Set([c.patient.address, c.medecin.address]);
  for (let i = 0; i < 200; i++) {
    const w = ethers.Wallet.createRandom().connect(provider); await provider.send('evm_setAccountBalance', [w.address, '0x56BC75E2D63100000']).catch(() => {});
    await provider.send('eth_sendTransaction', [{ from: c.admin.address, to: w.address, value: '0xDE0B6B3A7640000' }]);
    assert.ok(!lecteursAutorises.has(w.address));
    await reverts(c.cible.connect(w).lireDocuments.staticCall(c.patient.address), c.cible, 'AccesNonAutorise');
    await reverts(c.cible.connect(w).enregistrerActeur(w.address, 'x', R.Medecin), c.cible, 'NonAdmin');
    await reverts(c.cible.connect(w).ajouterDocument(c.patient.address, 't', 'c'), c.cible, 'ActeurNonVerifie');
    await reverts(c.cible.connect(w).supprimerDocument(c.patient.address, 0), c.cible, 'DocumentsImmuables');
    await reverts(c.cible.connect(w).accorderAcces(w.address), c.cible, 'DossierInexistant');
  }
});

(async () => {
  provider = new ethers.BrowserProvider(ganache.provider({ chain: { hardfork: 'shanghai' }, logging: { quiet: true }, wallet: { totalAccounts: 10, defaultBalance: 1000000 } }));
  S = []; for (let i = 0; i < 8; i++) S.push(await provider.getSigner(i));
  S = await Promise.all(S.map(async s => s)); // signers
  let pass = 0, fail = 0; const lines = [];
  for (const t of results) {
    try { const c = await fresh(t.kind); await t.fn(c); pass++; lines.push(`PASS  [${t.group}] ${t.id.padEnd(8)} ${t.desc}`); }
    catch (e) { fail++; lines.push(`FAIL  [${t.group}] ${t.id.padEnd(8)} ${t.desc}\n      -> ${String(e.message).split('\n')[0]}`); }
  }
  console.log(lines.join('\n')); console.log(`\n${pass} passed, ${fail} failed, ${results.length} total`);
  process.exit(fail ? 1 : 0);
})();
