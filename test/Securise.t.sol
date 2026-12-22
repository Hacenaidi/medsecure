// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import "forge-std/Test.sol";
import {MedSecure_Securise as S} from "../src/MedSecure_Securise.sol";
import {MedSecure_Attaquant, IMedSecure} from "../src/MedSecure_Attaquant.sol";

/// ÉTAPES 3 & 4 — Le MÊME contrat d'attaque est rejoué contre la version sécurisée (doit échouer),
/// puis on prouve que les usages légitimes fonctionnent toujours.
contract SecuriseTest is Test {
    S cible;
    MedSecure_Attaquant att;

    address admin = makeAddr("admin");
    address patient = makeAddr("patient");
    address medecin = makeAddr("medecin");
    address pharmacie = makeAddr("pharmacie");
    address assureur = makeAddr("assureur");
    address curieux = makeAddr("curieux");   // acteur légitime MAIS non autorisé par ce patient

    string constant CHIFFRE = "ipfs://bafy...chiffre-AES256-GCM";

    event DossierConsulte(address indexed patient, address indexed acteur, uint256 date);
    event AccesAccorde(address indexed patient, address indexed professionnel, S.Role role);

    function setUp() public {
        vm.startPrank(admin);
        cible = new S();
        cible.enregistrerActeur(medecin, "Dr Legit", S.Role.Medecin);
        cible.enregistrerActeur(pharmacie, "Pharmacie Centrale", S.Role.Pharmacie);
        cible.enregistrerActeur(assureur, "Assurance Sante", S.Role.Assurance);
        cible.enregistrerActeur(curieux, "Labo Curieux", S.Role.Laboratoire);
        vm.stopPrank();

        att = new MedSecure_Attaquant(address(cible));

        vm.startPrank(patient);
        cible.creerDossier("pseudo-alice");
        cible.accorderAcces(medecin);
        vm.stopPrank();

        vm.prank(medecin);
        cible.ajouterDocument(patient, "Analyse sang", CHIFFRE);
    }

    // =============== ÉTAPE 4 : les attaques F1..F9 sont BLOQUÉES ===============

    function test_F1_bloque_autoProclamation() public {
        vm.expectRevert(S.NonAdmin.selector);
        att.attaqueF1_sAutoProclamerMedecin();
        vm.expectRevert(S.NonAdmin.selector);
        att.attaqueF1_sAutoProclamerHopital();
        (, S.Role role,) = cible.acteurs(address(att));
        assertEq(uint256(uint8(role)), uint256(uint8(S.Role.Aucun)));
    }

    function test_F2_bloque_lectureSansAutorisation() public {
        vm.expectRevert(S.AccesNonAutorise.selector);
        att.attaqueF2_volerDossier(patient);
    }

    function test_F2_bloque_acteurVerifieMaisNonAutorise() public {
        vm.prank(curieux);
        vm.expectRevert(S.AccesNonAutorise.selector);
        cible.lireDocuments(patient);
    }

    function test_F3_bloque_fauxDocument() public {
        vm.expectRevert(S.ActeurNonVerifie.selector);
        att.attaqueF3_fauxDocument(patient, "Ordonnance", "Morphine");
    }

    function test_F3_bloque_dossierInexistant() public {
        vm.expectRevert(S.DossierInexistant.selector);
        att.attaqueF3_fauxDocument(makeAddr("fantome"), "x", "y");
    }

    function test_F3_bloque_acteurVerifieMaisNonAutorise() public {
        vm.prank(curieux);
        vm.expectRevert(S.AccesNonAutorise.selector);
        cible.ajouterDocument(patient, "Faux", "contenu");
    }

    function test_F4_bloque_suppressionDocument() public {
        vm.expectRevert(S.DocumentsImmuables.selector);
        att.attaqueF4_supprimerDocument(patient, 0);
        // même le médecin auteur ou le patient ne peuvent pas
        vm.prank(medecin);
        vm.expectRevert(S.DocumentsImmuables.selector);
        cible.supprimerDocument(patient, 0);
        vm.prank(patient);
        vm.expectRevert(S.DocumentsImmuables.selector);
        cible.supprimerDocument(patient, 0);
    }

    function test_F5_bloque_suppressionDossier() public {
        vm.expectRevert(S.DossierNonSupprimable.selector);
        att.attaqueF5_supprimerDossier(patient);
        vm.prank(admin);
        vm.expectRevert(S.DossierNonSupprimable.selector);
        cible.supprimerDossier(patient);
        assertTrue(cible.dossierExiste(patient));
    }

    function test_F6_bloque_modificationVerification() public {
        vm.expectRevert(S.NonAdmin.selector);
        att.attaqueF6_modifierVerification(medecin, false);
        (,, bool verifie) = cible.acteurs(medecin);
        assertTrue(verifie);
    }

    function test_F7_bloque_priseAdministration() public {
        vm.expectRevert(S.NonAdmin.selector);
        att.attaqueF7_prendreAdministration();
        assertEq(cible.administrateur(), admin);
    }

    function test_F8_bloque_ecrasementDossier() public {
        att.preparerDossier("Nom initial");
        vm.expectRevert(S.DossierDejaCree.selector);
        att.attaqueF8_creerDossier("Nom ecrase");
    }

    function test_F9_bloque_accesAdresseNonEnregistree() public {
        att.preparerDossier("pseudo-eve");
        vm.expectRevert(S.ActeurNonVerifie.selector);
        att.attaqueF9_accorderAcces(address(0xBEEF));
        vm.expectRevert(S.AdresseInvalide.selector);
        att.attaqueF9_accorderAcces(address(0));
    }

    function test_F9_bloque_doublon() public {
        vm.prank(patient);
        vm.expectRevert(S.DejaAutorise.selector);
        cible.accorderAcces(medecin);
    }

    function test_F9_bloque_accesSansDossier() public {
        // l'attaquant n'a pas de dossier : ne peut rien accorder
        vm.expectRevert(S.DossierInexistant.selector);
        att.attaqueF9_accorderAcces(medecin);
    }

    // seul le patient gère SES autorisations : un tiers n'a aucun moyen d'agir sur le dossier d'autrui
    function test_autorisations_tiersNePeutPasModifierDossierDAutrui() public {
        // curieux a un dossier : ses actions n'affectent que le sien
        vm.startPrank(curieux);
        cible.creerDossier("pseudo-curieux");
        vm.expectRevert(S.PasAutorise.selector);
        cible.retirerAcces(medecin);              // medecin n'a pas d'accès À SON dossier
        vm.stopPrank();
        // l'accès du médecin au dossier du vrai patient est intact
        vm.prank(medecin);
        assertEq(cible.lireDocuments(patient).length, 1);
    }

    // =============== USAGES LÉGITIMES ===============

    function test_legit_medecinLitEtEstJournalise() public {
        vm.expectEmit(true, true, false, true);
        emit DossierConsulte(patient, medecin, block.timestamp);
        vm.prank(medecin);
        S.Document[] memory docs = cible.lireDocuments(patient);
        assertEq(docs.length, 1);
        assertEq(docs[0].contenu, CHIFFRE);
        assertEq(docs[0].auteur, medecin);

        vm.prank(patient);
        S.AccesLog[] memory h = cible.historiqueAcces();
        assertEq(h.length, 1);
        assertEq(h[0].acteur, medecin);
        assertEq(h[0].dateAcces, block.timestamp);
    }

    function test_legit_patientLitSonDossierSansJournal() public {
        vm.prank(patient);
        assertEq(cible.lireDocuments(patient).length, 1);
        vm.prank(patient);
        assertEq(cible.historiqueAcces().length, 0);
    }

    function test_legit_historiqueReserveAuPatient() public {
        vm.prank(medecin);
        vm.expectRevert(S.DossierInexistant.selector);   // le médecin n'a pas de dossier -> pas d'historique
        cible.historiqueAcces();
    }

    function test_legit_pharmacieAutoriseeAjouteEtLit() public {
        vm.prank(patient);
        cible.accorderAcces(pharmacie);
        vm.prank(pharmacie);
        cible.ajouterDocument(patient, "Delivrance", "ipfs://chiffre-2");
        vm.prank(pharmacie);
        assertEq(cible.lireDocuments(patient).length, 2);
    }

    function test_legit_revocationEffective() public {
        vm.prank(patient);
        cible.retirerAcces(medecin);
        vm.prank(medecin);
        vm.expectRevert(S.AccesNonAutorise.selector);
        cible.lireDocuments(patient);
        vm.prank(medecin);
        vm.expectRevert(S.AccesNonAutorise.selector);
        cible.ajouterDocument(patient, "t", "c");
        vm.prank(patient);
        assertEq(cible.mesAutorisations().length, 0);
    }

    function test_legit_retraitSwapAndPopCoherent() public {
        vm.startPrank(patient);
        cible.accorderAcces(pharmacie);
        cible.accorderAcces(assureur);       // liste : medecin, pharmacie, assureur
        cible.retirerAcces(medecin);         // swap : assureur prend l'index 0
        address[] memory l = cible.mesAutorisations();
        assertEq(l.length, 2);
        assertEq(l[0], assureur);
        assertEq(l[1], pharmacie);
        cible.retirerAcces(assureur);        // l'index déplacé doit rester correct
        l = cible.mesAutorisations();
        assertEq(l.length, 1);
        assertEq(l[0], pharmacie);
        vm.stopPrank();
    }

    function test_legit_acteurDeVerifieEstBloqueEtRetabli() public {
        vm.prank(admin);
        cible.modifierVerification(medecin, false);
        vm.prank(medecin);
        vm.expectRevert(S.AccesNonAutorise.selector);
        cible.lireDocuments(patient);
        vm.prank(medecin);
        vm.expectRevert(S.ActeurNonVerifie.selector);
        cible.ajouterDocument(patient, "t", "c");

        vm.prank(admin);
        cible.modifierVerification(medecin, true);
        vm.prank(medecin);
        assertEq(cible.lireDocuments(patient).length, 1);
    }

    function test_legit_assureurLitMaisNAjoutePas() public {
        vm.prank(patient);
        cible.accorderAcces(assureur);
        vm.prank(assureur);
        assertEq(cible.lireDocuments(patient).length, 1);
        vm.prank(assureur);
        vm.expectRevert(S.RoleInvalide.selector);
        cible.ajouterDocument(patient, "Faux acte", "c");
    }

    function test_legit_transfertAdministrationDeuxEtapes() public {
        address nouveau = makeAddr("nouveau");
        vm.prank(admin);
        cible.transfererAdministration(nouveau);
        assertEq(cible.administrateur(), admin, "pas encore effectif");
        vm.prank(curieux);
        vm.expectRevert(S.NonAdminEnAttente.selector);
        cible.accepterAdministration();
        vm.prank(nouveau);
        cible.accepterAdministration();
        assertEq(cible.administrateur(), nouveau);
        vm.prank(admin);
        vm.expectRevert(S.NonAdmin.selector);
        cible.enregistrerActeur(makeAddr("x"), "x", S.Role.Medecin);
    }

    function test_validation_roleEtChaines() public {
        vm.startPrank(admin);
        vm.expectRevert(S.RoleInvalide.selector);
        cible.enregistrerActeur(makeAddr("a"), "n", S.Role.Patient);
        vm.expectRevert(S.RoleInvalide.selector);
        cible.enregistrerActeur(makeAddr("a"), "n", S.Role.Aucun);
        vm.expectRevert(S.AdresseInvalide.selector);
        cible.enregistrerActeur(address(0), "n", S.Role.Medecin);
        vm.expectRevert(S.ChaineInvalide.selector);
        cible.enregistrerActeur(makeAddr("a"), "", S.Role.Medecin);
        vm.stopPrank();

        vm.prank(medecin);
        vm.expectRevert(S.ChaineInvalide.selector);
        cible.ajouterDocument(patient, "", "c");
    }

    function test_limiteAutorisations() public {
        vm.startPrank(patient);
        // medecin = 1 autorisation ; on en ajoute 49 -> 50 (limite)
        for (uint160 i = 1; i <= 49; i++) {
            address a = address(uint160(0x1000) + i);
            vm.stopPrank();
            vm.prank(admin);
            cible.enregistrerActeur(a, "acteur", S.Role.Medecin);
            vm.startPrank(patient);
            cible.accorderAcces(a);
        }
        assertEq(cible.mesAutorisations().length, 50);
        vm.stopPrank();
        vm.prank(admin);
        cible.enregistrerActeur(address(0x9999), "un de trop", S.Role.Medecin);
        vm.prank(patient);
        vm.expectRevert(S.LimiteAutorisations.selector);
        cible.accorderAcces(address(0x9999));
    }

    // =============== FUZZING ===============

    /// Personne d'autre que le patient et les acteurs autorisés ne lit jamais.
    function testFuzz_nulNePeutLireSansAutorisation(address appelant) public {
        vm.assume(appelant != patient && appelant != medecin);
        vm.prank(appelant);
        vm.expectRevert(S.AccesNonAutorise.selector);
        cible.lireDocuments(patient);
    }

    /// Seul l'admin enregistre des acteurs (aucun appelant, aucun rôle).
    function testFuzz_seulAdminEnregistre(address appelant, address compte, uint8 roleRaw) public {
        vm.assume(appelant != admin);
        S.Role role = S.Role(bound(roleRaw, 0, 7));
        vm.prank(appelant);
        vm.expectRevert(S.NonAdmin.selector);
        cible.enregistrerActeur(compte, "nom", role);
    }

    /// Nul ne peut ajouter de document sans être acteur vérifié ET autorisé.
    function testFuzz_nulNAjouteSansAutorisation(address appelant) public {
        vm.assume(appelant != medecin);
        vm.prank(appelant);
        vm.expectRevert();
        cible.ajouterDocument(patient, "t", "c");
    }

    /// Seul le patient agit sur ses autorisations : un appelant sans dossier est rejeté.
    function testFuzz_autorisationsReserveesAuPatient(address appelant, address cibleAcces) public {
        vm.assume(appelant != patient && !cible.dossierExiste(appelant));
        vm.prank(appelant);
        vm.expectRevert(S.DossierInexistant.selector);
        cible.accorderAcces(cibleAcces);
        vm.prank(appelant);
        vm.expectRevert(S.DossierInexistant.selector);
        cible.retirerAcces(cibleAcces);
    }

    /// Le nombre de documents ne diminue jamais, quelle que soit la séquence d'appels de suppression.
    function testFuzz_documentsImmuables(address appelant, uint256 index) public {
        vm.prank(appelant);
        vm.expectRevert(S.DocumentsImmuables.selector);
        cible.supprimerDocument(patient, index);
        vm.prank(patient);
        assertEq(cible.lireDocuments(patient).length, 1);
    }
}
