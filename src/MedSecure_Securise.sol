// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

/// @title MedSecure — version sécurisée
/// @notice Mêmes fonctionnalités métier que MedSecure_vulnerable.sol, failles corrigées.
/// @dev Chaque correction est marquée "FIX Fx" (voir tableau de correspondance du rapport).
///      LIMITE ASSUMÉE : les données on-chain sont publiques. `contenu` ne doit contenir
///      qu'un CHIFFRÉ ou un CID IPFS d'un fichier chiffré hors-chaîne (jamais du clair).
contract MedSecure_Securise {
    // ---------------- Types (identiques à la version vulnérable : ABI compatible) -------------
    enum Role { Aucun, Patient, Medecin, Pharmacie, Laboratoire, Radiologie, Hopital, Assurance }

    struct Document {
        string titre;
        string contenu;   // FIX F11 : chiffré hors-chaîne / CID chiffré, jamais du clair
        address auteur;
        uint dateAjout;
    }

    struct Acteur {
        string nom;
        Role role;
        bool estVerifie;
    }

    struct AccesLog {
        address acteur;
        uint dateAcces;
    }

    struct DossierPatient {
        string nomPatient;
        address proprietaire;
        bool existe;                                   // FIX F8 : existence explicite
        Document[] documents;
        mapping(address => bool) accesAutorise;
        mapping(address => uint256) indexAutorisation; // 1-based, 0 = absent (retrait O(1))
        address[] listeAutorisations;
        AccesLog[] historique;                         // FIX F10 : journal des consultations
    }

    // ---------------- Erreurs personnalisées ----------------
    error NonAdmin();
    error NonAdminEnAttente();
    error AdresseInvalide();
    error RoleInvalide();
    error ChaineInvalide();
    error DossierDejaCree();
    error DossierInexistant();
    error ActeurNonVerifie();
    error AccesNonAutorise();
    error DejaAutorise();
    error PasAutorise();
    error LimiteAutorisations();
    error DocumentsImmuables();
    error DossierNonSupprimable();

    // ---------------- Constantes ----------------
    uint256 public constant MAX_AUTORISATIONS = 50;   // FIX F9 : borne anti-DoS
    uint256 public constant MAX_TITRE = 128;
    uint256 public constant MAX_CONTENU = 4096;

    // ---------------- Stockage ----------------
    address public administrateur;
    address public administrateurEnAttente;
    mapping(address => Acteur) public acteurs;
    mapping(address => DossierPatient) private dossiers;   // FIX F2 : plus de getter public

    // ---------------- Événements ----------------
    event DossierCree(address indexed patient);             // FIX : le nom n'est plus publié
    event AccesAccorde(address indexed patient, address indexed professionnel, Role role);
    event AccesRetire(address indexed patient, address indexed professionnel);
    event DocumentAjoute(address indexed patient, string titre, address indexed auteur);
    event ActeurEnregistre(address indexed compte, string nom, Role role);
    event VerificationModifiee(address indexed compte, bool statut);
    event DossierConsulte(address indexed patient, address indexed acteur, uint256 date); // FIX F10
    event AdministrationProposee(address indexed actuel, address indexed propose);
    event AdministrationTransferee(address indexed ancien, address indexed nouveau);

    // ---------------- Modificateurs ----------------
    modifier onlyAdmin() {                                   // FIX F1/F6/F7
        if (msg.sender != administrateur) revert NonAdmin();
        _;
    }

    modifier onlyPatient() {                                 // FIX F8/F9
        if (!dossiers[msg.sender].existe) revert DossierInexistant();
        _;
    }

    constructor() {
        administrateur = msg.sender;
    }

    // =====================================================
    //  ENREGISTREMENT DES ACTEURS
    // =====================================================
    /// FIX F1 : seul l'administrateur (après vérification hors-chaîne : ordre des médecins, etc.)
    /// enregistre un acteur. Un acteur ne peut jamais se déclarer lui-même.
    function enregistrerActeur(address compte, string memory nom, Role role) external onlyAdmin {
        if (compte == address(0)) revert AdresseInvalide();
        if (role == Role.Aucun || role == Role.Patient) revert RoleInvalide(); // pas d'auto-promotion « Patient »
        if (bytes(nom).length == 0 || bytes(nom).length > MAX_TITRE) revert ChaineInvalide();
        acteurs[compte] = Acteur({nom: nom, role: role, estVerifie: true});
        emit ActeurEnregistre(compte, nom, role);
    }

    /// FIX F6 : réservé à l'administrateur + événement de traçabilité.
    function modifierVerification(address compte, bool statut) external onlyAdmin {
        if (acteurs[compte].role == Role.Aucun) revert ActeurNonVerifie();
        acteurs[compte].estVerifie = statut;
        emit VerificationModifiee(compte, statut);
    }

    // =====================================================
    //  CRÉATION ET GESTION DU DOSSIER
    // =====================================================
    /// FIX F8 : un seul dossier par adresse, nom borné, pas d'écrasement.
    function creerDossier(string memory nomPatient) external {
        DossierPatient storage d = dossiers[msg.sender];
        if (d.existe) revert DossierDejaCree();
        if (bytes(nomPatient).length == 0 || bytes(nomPatient).length > MAX_TITRE) revert ChaineInvalide();
        d.nomPatient = nomPatient;
        d.proprietaire = msg.sender;
        d.existe = true;
        emit DossierCree(msg.sender);
    }

    /// FIX F9 : dossier requis, acteur vérifié, pas de doublon, liste bornée.
    function accorderAcces(address professionnel) external onlyPatient {
        if (professionnel == address(0) || professionnel == msg.sender) revert AdresseInvalide();
        if (!_estActeurVerifie(professionnel)) revert ActeurNonVerifie();
        DossierPatient storage d = dossiers[msg.sender];
        if (d.accesAutorise[professionnel]) revert DejaAutorise();
        if (d.listeAutorisations.length >= MAX_AUTORISATIONS) revert LimiteAutorisations();
        d.accesAutorise[professionnel] = true;
        d.listeAutorisations.push(professionnel);
        d.indexAutorisation[professionnel] = d.listeAutorisations.length;
        emit AccesAccorde(msg.sender, professionnel, acteurs[professionnel].role);
    }

    /// FIX F9 : retrait réel (swap & pop), état cohérent. Seul le patient (msg.sender) agit sur SON dossier.
    function retirerAcces(address professionnel) external onlyPatient {
        DossierPatient storage d = dossiers[msg.sender];
        if (!d.accesAutorise[professionnel]) revert PasAutorise();
        uint256 idx = d.indexAutorisation[professionnel] - 1;
        uint256 dernier = d.listeAutorisations.length - 1;
        if (idx != dernier) {
            address deplace = d.listeAutorisations[dernier];
            d.listeAutorisations[idx] = deplace;
            d.indexAutorisation[deplace] = idx + 1;
        }
        d.listeAutorisations.pop();
        delete d.indexAutorisation[professionnel];
        d.accesAutorise[professionnel] = false;
        emit AccesRetire(msg.sender, professionnel);
    }

    // =====================================================
    //  AJOUT ET CONSULTATION DE DOCUMENTS
    // =====================================================
    /// FIX F3 : l'auteur doit être un acteur vérifié, de rôle « producteur de documents »,
    /// ET autorisé par le patient. Le dossier doit exister.
    function ajouterDocument(address patient, string memory titre, string memory contenu) external {
        DossierPatient storage d = dossiers[patient];
        if (!d.existe) revert DossierInexistant();
        if (!_estActeurVerifie(msg.sender)) revert ActeurNonVerifie();
        Role r = acteurs[msg.sender].role;
        if (r == Role.Assurance) revert RoleInvalide();        // un assureur ne produit pas d'actes médicaux
        if (!d.accesAutorise[msg.sender]) revert AccesNonAutorise();
        if (bytes(titre).length == 0 || bytes(titre).length > MAX_TITRE) revert ChaineInvalide();
        if (bytes(contenu).length == 0 || bytes(contenu).length > MAX_CONTENU) revert ChaineInvalide();
        d.documents.push(Document({titre: titre, contenu: contenu, auteur: msg.sender, dateAjout: block.timestamp}));
        emit DocumentAjoute(patient, titre, msg.sender);
    }

    /// FIX F2 + F10 : lecture réservée au patient ou à un acteur vérifié ET autorisé.
    /// La fonction n'est plus `view` : chaque lecture par un tiers est journalisée (patient consulte l'historique).
    function lireDocuments(address patient) external returns (Document[] memory) {
        DossierPatient storage d = dossiers[patient];
        if (!d.existe) revert DossierInexistant();
        if (msg.sender != patient) {
            if (!_estActeurVerifie(msg.sender) || !d.accesAutorise[msg.sender]) revert AccesNonAutorise();
            d.historique.push(AccesLog({acteur: msg.sender, dateAcces: block.timestamp}));
            emit DossierConsulte(patient, msg.sender, block.timestamp);
        }
        return d.documents;
    }

    /// FIX F10 : seul le patient lit son historique d'accès.
    function historiqueAcces() external view onlyPatient returns (AccesLog[] memory) {
        return dossiers[msg.sender].historique;
    }

    /// Liste des acteurs actuellement autorisés (visible du seul patient).
    function mesAutorisations() external view onlyPatient returns (address[] memory) {
        return dossiers[msg.sender].listeAutorisations;
    }

    /// Existence d'un dossier (information non sensible).
    function dossierExiste(address patient) external view returns (bool) {
        return dossiers[patient].existe;
    }

    /// FIX F4 : les documents sont immuables (traçabilité médico-légale).
    function supprimerDocument(address, uint) external pure {
        revert DocumentsImmuables();
    }

    // =====================================================
    //  ADMINISTRATION
    // =====================================================
    /// FIX F7 : transfert en deux étapes (anti-erreur d'adresse) réservé à l'administrateur.
    function transfererAdministration(address nouveauAdmin) external onlyAdmin {
        if (nouveauAdmin == address(0)) revert AdresseInvalide();
        administrateurEnAttente = nouveauAdmin;
        emit AdministrationProposee(msg.sender, nouveauAdmin);
    }

    function accepterAdministration() external {
        if (msg.sender != administrateurEnAttente) revert NonAdminEnAttente();
        emit AdministrationTransferee(administrateur, msg.sender);
        administrateur = msg.sender;
        administrateurEnAttente = address(0);
    }

    /// FIX F5 : aucune suppression de dossier possible (ni par un tiers, ni par l'admin).
    function supprimerDossier(address) external pure {
        revert DossierNonSupprimable();
    }

    // ---------------- Interne ----------------
    function _estActeurVerifie(address a) internal view returns (bool) {
        Acteur storage ac = acteurs[a];
        return ac.role != Role.Aucun && ac.estVerifie;
    }
}
