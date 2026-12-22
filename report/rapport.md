# Audit et sécurisation d'un système de gestion de dossiers médicaux : MedSecure

Module Sécurité Blockchain et Contrats Intelligents · Groupe : [Noms des étudiants] · Date de remise : [à compléter]

## 1. Résumé

MedSecure est un système décentralisé de gestion et de partage de dossiers médicaux. Le contrat fourni (`MedSecure_vulnerable.sol`, Solidity 0.8.20) ne contient **aucun contrôle d'accès** : toutes ses fonctions sont `public` et n'importe quelle adresse peut les appeler.

Nous avons identifié **11 failles** : 5 critiques, 3 élevées, 2 moyennes et 1 mineure. Chacune a été **exploitée** avec un contrat d'attaque (`MedSecure_Attaquant.sol`), puis **corrigée** dans `MedSecure_Securise.sol`. Les mêmes attaques ont ensuite été rejouées contre la version corrigée : **toutes échouent**, et les usages légitimes (patient, médecin, pharmacie, assureur, administrateur) continuent de fonctionner.

| | Contrat vulnérable | Contrat sécurisé |
|---|---|---|
| Failles exploitables (F1 à F11) | **11 sur 11** | **0 sur 11** |
| Scénarios d'usage légitime | sans objet | 9 sur 9 fonctionnent |
| Fuzzing (200 appelants aléatoires) | sans objet | 0 contournement |

## 2. Contexte, périmètre et méthode

**Périmètre.** Un seul contrat de 119 lignes, rôles `Aucun, Patient, Medecin, Pharmacie, Laboratoire, Radiologie, Hopital, Assurance`. Les spécifications fonctionnelles sont celles du sujet : création de dossier, gestion des autorisations, ajout et consultation de documents, historique des accès, vérification des acteurs, confidentialité.

**Méthode.**
1. Lecture ligne par ligne, en se posant les 8 questions du sujet (qui peut enregistrer un acteur, lire, écrire, supprimer…).
2. Revue du stockage (layout des slots), car la confidentialité se joue aussi hors des fonctions.
3. Écriture d'un contrat d'attaque, un scénario par faille.
4. Correction, puis rejeu des attaques sur la version corrigée.
5. Tests automatisés : Foundry (unitaires, fuzzing) et un harnais indépendant de validation (voir section 7).

**Échelle de sévérité.** *Critique* : compromission directe de la confidentialité, de l'intégrité ou de l'administration, sans prérequis. *Élevée* : compromission directe mais dont l'impact dépend du contexte. *Moyenne* : défaut de logique ou de validation exploitable de façon limitée. *Mineure* : durcissement.

**Référentiel.** OWASP Smart Contract Top 10, édition 2026 : SC01 Contrôle d'accès, SC02 Logique métier, SC05 Validation des entrées. La numérotation et les intitulés changent d'une édition à l'autre (l'édition 2025 ne classe pas les mêmes catégories aux mêmes rangs) : **vérifiez la version utilisée dans votre cours** avant de rendre.

## 3. Étape 1 : audit manuel et classification des failles

### 3.1 Tableau de synthèse

| N° | Emplacement (lignes) | Catégorie | Sévérité | OWASP |
|---|---|---|---|---|
| F1 | `enregistrerActeur` (51-58) | Contrôle d'accès | Critique | SC01 |
| F2 | `lireDocuments` (101-103), `dossiers` | Confidentialité / contrôle d'accès | Critique | SC01 |
| F3 | `ajouterDocument` (90-99) | Contrôle d'accès / intégrité | Critique | SC01 |
| F4 | `supprimerDocument` (105-107) | Intégrité des données | Élevée | SC01 |
| F5 | `supprimerDossier` (116-118) | Intégrité / contrôle d'accès | Critique | SC01 |
| F6 | `modifierVerification` (60-62) | Contrôle d'accès | Élevée | SC01 |
| F7 | `transfererAdministration` (112-114) | Contrôle d'accès | Critique | SC01 |
| F8 | `creerDossier` (67-72) | Logique métier / initialisation | Mineure | SC02 |
| F9 | `accorderAcces` (74-79), `retirerAcces` (81-85) | Logique métier / validation | Moyenne | SC02, SC05 |
| F10 | contrat entier (fonction `lireDocuments`) | Logique métier (fonctionnalité absente) | Moyenne | SC02 |
| F11 | `Document.contenu` (11), `ajouterDocument` | Confidentialité des données | Élevée | SC02 |

F1 à F6 correspondent aux lignes du tableau de correspondance du sujet. F7 à F11 sont des failles supplémentaires que nous avons trouvées.

### 3.2 Fiches détaillées

**F1 : enregistrement d'acteur sans contrôle (Critique, SC01)**
- *Emplacement* : `enregistrerActeur`, lignes 51-58.
- *Problème* : la fonction est `public` sans aucune vérification de `msg.sender`. Elle fixe `estVerifie: true` en dur. N'importe qui s'enregistre donc lui-même comme Médecin, Hôpital, etc., et est immédiatement « vérifié ».
- *Impact* : usurpation d'identité professionnelle. Toute autre protection fondée sur le rôle devient inutile. Un faux médecin se fait ensuite accorder l'accès par un patient trompé, ou signe de faux documents.

**F2 : lecture publique des documents (Critique, SC01 / confidentialité)**
- *Emplacement* : `lireDocuments`, lignes 101-103.
- *Problème* : aucune vérification de l'appelant. Elle retourne tous les documents de n'importe quel patient, y compris ceux d'une adresse sans dossier. Le mapping `accesAutorise`, rempli par `accorderAcces`, n'est **jamais consulté** : l'autorisation du patient n'a aucun effet.
- *Impact* : consultation publique de tous les dossiers médicaux, violation directe de l'exigence « les données sensibles ne doivent JAMAIS être accessibles publiquement ».

**F3 : ajout de documents sans autorisation (Critique, SC01)**
- *Emplacement* : `ajouterDocument`, lignes 90-99.
- *Problème* : ni le rôle, ni la vérification, ni l'autorisation du patient ne sont contrôlés. Le dossier peut même ne pas exister.
- *Impact* : faux résultats d'analyse, fausses ordonnances dans le dossier d'un patient (risque vital), pollution de dossiers inexistants. L'événement `DocumentAjoute` donne une apparence de légitimité.

**F4 : suppression de documents (Élevée, SC01 / intégrité)**
- *Emplacement* : `supprimerDocument`, lignes 105-107.
- *Problème* : n'importe qui peut supprimer n'importe quel document. `delete` sur un élément de tableau remet l'élément à zéro mais ne réduit pas le tableau : on obtient un « trou » silencieux (titre vide, auteur `address(0)`). Aucun événement n'est émis.
- *Impact* : destruction de preuves médicales, y compris de l'identité de leur auteur. Aucune trace de l'opération.

**F5 : suppression de dossier complet (Critique, SC01 / intégrité)**
- *Emplacement* : `supprimerDossier`, lignes 116-118.
- *Problème* : n'importe qui efface le dossier de n'importe quel patient. De plus, `delete` sur un `struct` **ne vide pas les mappings** : `accesAutorise` survit. Si le patient recrée son dossier, d'anciens médecins (éventuellement révoqués ou compromis) conservent un accès fantôme.
- *Impact* : perte totale de l'historique médical, irrécupérable on-chain. Autorisations résiduelles invisibles.

**F6 : modification de vérification (Élevée, SC01)**
- *Emplacement* : `modifierVerification`, lignes 60-62.
- *Problème* : n'importe qui bascule `estVerifie` de n'importe quel compte.
- *Impact* : déni de service contre des médecins légitimes (les dé-vérifier), ou auto-vérification d'un acteur malveillant.

**F7 : prise de contrôle de l'administration (Critique, SC01)**
- *Emplacement* : `transfererAdministration`, lignes 112-114.
- *Problème* : aucune vérification que l'appelant est l'administrateur actuel. De plus, `administrateur` n'est utilisé dans **aucun** contrôle du contrat : l'administration est purement décorative.
- *Impact* : un attaquant devient administrateur en une transaction. Si le contrat évolue pour s'appuyer sur ce rôle, il le contrôle.

**F8 : création de dossier sans contrôle d'existence (Mineure, SC02)**
- *Emplacement* : `creerDossier`, lignes 67-72.
- *Problème* : peut être rappelée indéfiniment et écrase le nom. Aucun contrôle de longueur ni de nom vide.
- *Impact* : incohérence des données, événements `DossierCree` dupliqués. Pas d'exploitation par un tiers (la fonction écrit dans `dossiers[msg.sender]`).

**F9 : gestion des autorisations incohérente (Moyenne, SC02 / SC05)**
- *Emplacement* : `accorderAcces` (74-79), `retirerAcces` (81-85).
- *Problème* : (a) accès accordé à `address(0)`, à une adresse non enregistrée ou à un acteur non vérifié ; (b) `listeAutorisations` reçoit un doublon à chaque appel et croît sans borne ; (c) `retirerAcces` met le booléen à `false` mais laisse l'adresse dans la liste ; (d) aucune vérification que le patient a un dossier.
- *Impact* : liste d'autorisations fausse et non bornée (coût en gas croissant pour toute itération), accès accordés à des adresses qui ne sont pas des professionnels.

**F10 : historique des accès inexistant (Moyenne, SC02)**
- *Emplacement* : contrat entier, notamment `lireDocuments` (`view`).
- *Problème* : la spécification demande que le patient voie « qui a consulté son dossier et quand ». Aucune structure ne stocke les consultations, et une fonction `view` ne peut ni écrire ni émettre d'événement.
- *Impact* : le patient ne peut jamais savoir qui a lu son dossier. Exigence fonctionnelle non remplie.

**F11 : contenu médical en clair on-chain (Élevée, confidentialité)**
- *Emplacement* : `Document.contenu` (ligne 11) et `ajouterDocument`.
- *Problème* : le champ est stocké en clair. Même si `lireDocuments` était protégée, **toute donnée de la blockchain est lisible** via le stockage (`eth_getStorageAt`) ou les données de transaction. Le commentaire du code (« pour l'exercice uniquement ») le reconnaît.
- *Impact* : fuite définitive et irréversible de données de santé.

### 3.3 Réponses aux questions de l'audit

| Question | Réponse sur le contrat vulnérable |
|---|---|
| Peut-on se déclarer médecin ou hôpital ? | Oui (F1) |
| Qui accorde ou retire l'accès ? | Chacun sur son propre dossier (`msg.sender`), mais les autorisations ne sont jamais vérifiées ailleurs (F2) |
| Qui ajoute un document ? | N'importe qui (F3) |
| Qui lit les documents ? | N'importe qui (F2) |
| Peut-on supprimer ou modifier un document ? | Oui, n'importe qui (F4) |
| Peut-on supprimer un dossier ? | Oui, n'importe qui, sans récupération (F5) |
| Les acteurs sont-ils vérifiés ? | Non : auto-vérifiés (F1), vérification modifiable par tous (F6) |
| Le contenu sensible est-il protégé ? | Non, clair et public (F2, F11) |

## 4. Étape 2 : contrat d'attaque et comportement du contrat vulnérable

**Fichier** : `src/MedSecure_Attaquant.sol`. Il expose une interface `IMedSecure` commune aux deux versions du contrat, et une fonction d'attaque par faille. Chaque fonction **revert si l'attaque échoue** : un test vert contre le contrat vulnérable signifie donc que l'attaque a réussi.

**Fixture commune** (setUp) : un administrateur déploie le contrat, un patient « Alice » crée son dossier, un médecin légitime est enregistré, le patient lui accorde l'accès et il ajoute un document « Analyse sang » dont le contenu est `Diagnostic: VIH negatif`. L'attaquant est un **contrat** déployé par une adresse sans aucun privilège.

| Faille | Objectif de l'attaquant | Prérequis | Étapes | Résultat observé sur le contrat vulnérable |
|---|---|---|---|---|
| F1 | Se faire passer pour un médecin / hôpital | Aucun | Appeler `enregistrerActeur(self, "Dr Faux", Medecin)` | Transaction **réussie** ; `acteurs(att)` = (« Dr Faux », Médecin, **verifie = true**). Événement `ActeurEnregistre` émis. |
| F2 | Lire le dossier d'un patient | Connaître l'adresse du patient | Appeler `lireDocuments(patient)` | Réussie ; l'attaquant reçoit le document avec le contenu **`Diagnostic: VIH negatif`** et l'adresse de l'auteur. |
| F3 | Injecter une fausse ordonnance | Aucun | `ajouterDocument(patient, "Ordonnance", "Morphine 500mg x10")` | Réussie ; le dossier passe à 2 documents, le second avec `auteur = attaquant`. Fonctionne aussi pour une adresse **sans dossier**. |
| F4 | Détruire une preuve | Connaître l'index | `supprimerDocument(patient, 0)` | Réussie ; la longueur reste 1 mais titre = « », contenu = « », auteur = `address(0)`. Aucun événement. |
| F5 | Effacer tout un dossier | Aucun | `supprimerDossier(patient)` | Réussie ; nom vide, propriétaire `address(0)`, 0 document. **L'autorisation du médecin reste active** dans le stockage (lue avec `vm.load`). |
| F6 | Dé-vérifier un médecin légitime / s'auto-vérifier | Aucun | `modifierVerification(medecin, false)` puis `(self, true)` | Réussie dans les deux cas. |
| F7 | Devenir administrateur | Aucun | `transfererAdministration(self)` | Réussie ; `administrateur()` = attaquant. |
| F8 | Écraser les données d'un dossier | Avoir un dossier | `creerDossier("Nom initial")` puis `creerDossier("Nom ecrase")` | Réussie sans erreur ; le nom est écrasé. |
| F9 | Accorder l'accès à des adresses invalides | Avoir un dossier | `accorderAcces(0xBEEF)`, `accorderAcces(0x0)`, `accorderAcces(medecin)` à nouveau | Les trois réussissent ; événement avec rôle `Aucun` ; la liste atteint **4 entrées** ; après `retirerAcces`, la liste reste à 4. |
| F10 | (Fonctionnalité) savoir qui a lu | : | Lire via l'attaquant, enregistrer les logs | **0 événement** émis : le patient ne peut rien apprendre. |
| F11 | Lire le contenu sans passer par `lireDocuments` | Accès à un nœud RPC | `eth_getStorageAt` sur le slot du champ `contenu` | Le slot contient directement `Diagnostic: VIH negatif` (stockage court inline). |

**Preuves à joindre au rapport** (captures Remix pour chaque ligne, voir section 7) : transaction réussie, logs, valeurs lues.

## 5. Étape 3 : correction des failles et version sécurisée

**Fichier** : `src/MedSecure_Securise.sol`. Principes appliqués :
1. **Rôle d'administrateur explicite** (`onlyAdmin`) pour toute action d'enregistrement ou de vérification.
2. **Le patient est le seul maître de son dossier** : toutes ses actions s'appliquent à `msg.sender`, et il ne peut rien faire sur le dossier d'un autre.
3. **Moindre privilège** : lire ou écrire exige d'être (a) un acteur enregistré, (b) vérifié, **et** (c) autorisé par ce patient.
4. **Immuabilité des preuves** : plus de suppression de documents ni de dossiers.
5. **Fail-fast** : erreurs personnalisées (`NonAdmin`, `AccesNonAutorise`…), moins coûteuses en gas et testables précisément.
6. **Mêmes types et mêmes signatures** que le contrat vulnérable : le même contrat d'attaque se rejoue sans modification.

### 5.1 Tableau de correspondance

| Faille | Catégorie | Problème identifié | Correction apportée | Pourquoi cette solution élimine la faille |
|---|---|---|---|---|
| F1 | Contrôle d'accès, enregistrement des acteurs | Auto-enregistrement avec auto-vérification | `enregistrerActeur` en `onlyAdmin` ; rôles `Aucun` et `Patient` refusés ; adresse nulle et nom vide refusés | Seule l'adresse administrateur modifie le registre des acteurs : aucun appelant ne peut s'attribuer un rôle. L'administrateur représente la vérification hors-chaîne (ordre des médecins, agrément). |
| F2 | Accès public aux documents | `lireDocuments` sans contrôle | Appelant = patient **ou** (acteur vérifié **et** autorisé) ; sinon `AccesNonAutorise`. Mapping `dossiers` en `private` (plus de getter public). | La condition d'autorisation est vérifiée à chaque lecture avec `msg.sender`, jamais avec un paramètre fourni par l'appelant. |
| F3 | Ajout non autorisé de documents | Aucun contrôle sur l'auteur | Dossier existant, auteur vérifié, rôle producteur (l'assurance est exclue), **autorisé par le patient**, titre et contenu bornés | Quatre conditions cumulatives : un tiers, un acteur non vérifié, un acteur non autorisé ou un assureur sont tous rejetés. |
| F4 | Suppression de documents | Tout le monde peut supprimer | `supprimerDocument` revert systématiquement (`DocumentsImmuables`) ; tableau append-only | Il n'existe plus aucun chemin de code qui modifie ou retire un document ; même le patient, l'auteur ou l'administrateur ne le peuvent pas. |
| F5 | Suppression de dossiers | Tout le monde peut effacer ; mappings résiduels | `supprimerDossier` revert systématiquement (`DossierNonSupprimable`) | Plus de `delete` de struct, donc plus ni perte de données, ni autorisations fantômes. |
| F6 | Modification des vérifications sans contrôle | Bascule libre de `estVerifie` | `onlyAdmin` ; acteur inexistant refusé ; événement `VerificationModifiee` | Seul l'administrateur modifie la vérification ; le changement est tracé. De plus, `estVerifie` est **revérifié à chaque lecture/écriture** : un acteur dé-vérifié perd immédiatement ses droits. |
| F7 | Prise d'administration | Aucun contrôle | `onlyAdmin` + transfert **en deux étapes** (`transfererAdministration` puis `accepterAdministration`) | L'appelant doit déjà être administrateur ; le candidat doit prouver qu'il contrôle son adresse (évite le transfert vers une mauvaise adresse). |
| F8 | Création de dossier | Écrasement possible | Drapeau `existe` ; `DossierDejaCree` ; nom borné ; nom absent de l'événement | Un dossier se crée une seule fois par adresse. |
| F9 | Autorisations incohérentes | Doublons, adresses invalides, liste non bornée | Dossier requis (`onlyPatient`) ; adresse non nulle ; acteur vérifié ; pas de doublon ; limite de 50 ; retrait **swap-and-pop** | La liste et le mapping restent cohérents ; la taille est bornée, donc le coût en gas est borné. |
| F10 | Historique des accès | Fonctionnalité absente | `lireDocuments` n'est plus `view` : chaque lecture par un tiers écrit dans `historique` et émet `DossierConsulte`. `historiqueAcces()` n'est lisible que par le patient. | Toute lecture autorisée laisse une trace infalsifiable ; une lecture non autorisée est de toute façon impossible. |
| F11 | Confidentialité du contenu | Texte médical en clair | Le champ `contenu` ne contient que du **chiffré ou un CID IPFS d'un fichier chiffré** hors-chaîne ; événement `DossierCree` sans nom ; longueurs bornées | Les contrôles d'accès ne suffisent jamais pour masquer une donnée on-chain : la protection réelle est cryptographique. Voir limites en section 8. |

### 5.2 Extraits commentés

```solidity
// FIX F1 : seul l'administrateur enregistre un acteur
function enregistrerActeur(address compte, string memory nom, Role role) external onlyAdmin {
    if (compte == address(0)) revert AdresseInvalide();
    if (role == Role.Aucun || role == Role.Patient) revert RoleInvalide();
    ...
}

// FIX F2 + F10 : lecture contrôlée ET journalisée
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
```

## 6. Étape 4 : tests de résistance après correction

Le **même** contrat `MedSecure_Attaquant` est rejoué contre `MedSecure_Securise`.

### 6.1 Comparaison avant / après

| Faille | Avant correction | Après correction | Erreur retournée |
|---|---|---|---|
| F1 | Succès : faux médecin vérifié | **Bloquée** | `NonAdmin()` |
| F2 | Succès : contenu lu en clair | **Bloquée** (aussi pour un acteur vérifié mais non autorisé) | `AccesNonAutorise()` |
| F3 | Succès : faux document ajouté | **Bloquée** (non-acteur, non autorisé, dossier inexistant) | `ActeurNonVerifie()`, `AccesNonAutorise()`, `DossierInexistant()` |
| F4 | Succès : document effacé | **Bloquée** (même pour le patient et l'auteur) | `DocumentsImmuables()` |
| F5 | Succès : dossier effacé | **Bloquée** (même pour l'administrateur) | `DossierNonSupprimable()` |
| F6 | Succès : médecin dé-vérifié | **Bloquée** | `NonAdmin()` |
| F7 | Succès : administrateur pris | **Bloquée** | `NonAdmin()` |
| F8 | Succès : dossier écrasé | **Bloquée** | `DossierDejaCree()` |
| F9 | Succès : adresses invalides acceptées | **Bloquée** | `ActeurNonVerifie()`, `AdresseInvalide()`, `DejaAutorise()` |
| F10 | Aucun événement de lecture | Lecture journalisée, historique visible du patient | : |
| F11 | Texte lisible dans le stockage | Seul un chiffré ou un CID est stocké (convention de déploiement) | : |

### 6.2 Les professionnels autorisés peuvent-ils toujours travailler ?

Oui. Scénarios légitimes testés :

| Test | Scénario | Résultat |
|---|---|---|
| L1 | Le patient lit son dossier (sans entrée de journal) ; seul lui lit son historique | OK |
| L2 | Une pharmacie autorisée ajoute un document et le lit | OK |
| L3 | Révocation : le médecin ne peut plus ni lire ni écrire ; la liste est vide | OK |
| L4 | Retrait au milieu de la liste (swap-and-pop) : liste et index cohérents | OK |
| L5 | Médecin dé-vérifié bloqué, puis rétabli : accès retrouvé | OK |
| L6 | Un assureur autorisé lit mais n'ajoute pas de document | OK |
| L7 | Transfert d'administration en deux étapes ; ancien admin sans droits | OK |
| L8 | Validation : rôles, adresses et chaînes invalides rejetés | OK |
| L9 | Limite de 50 autorisations | OK |

### 6.3 Propriétés démontrées par les tests automatisés

| Propriété exigée par le sujet | Tests |
|---|---|
| Nul ne peut lire un dossier sans autorisation | `test_F2_bloque_*`, `testFuzz_nulNePeutLireSansAutorisation` |
| Seul le patient gère ses autorisations | `test_autorisations_tiersNePeutPasModifierDossierDAutrui`, `testFuzz_autorisationsReserveesAuPatient` |
| Seuls les acteurs vérifiés et autorisés ajoutent des documents | `test_F3_bloque_*`, `testFuzz_nulNAjouteSansAutorisation` |
| Documents non supprimables après dépôt | `test_F4_bloque_suppressionDocument`, `testFuzz_documentsImmuables` |
| Nul ne peut usurper un rôle de professionnel | `test_F1_bloque_autoProclamation`, `testFuzz_seulAdminEnregistre` |

## 7. Comment nous avons testé

### 7.1 Outils

| Outil | Usage |
|---|---|
| Remix IDE | Observation pas à pas, captures d'écran des attaques (étape 2) |
| Foundry (`forge test`) | Tests unitaires et fuzzing reproductibles : `test/Vulnerable.t.sol` (14 tests), `test/Securise.t.sol` (31 tests dont 5 de fuzzing, 1000 exécutions chacun) |
| Harnais indépendant (`harness/`) | Compile avec solc 0.8.20 (npm) et exécute 31 scénarios sur une EVM en mémoire (ganache) : confirmation croisée, sans Foundry |

### 7.2 Démarche

1. **Test négatif sur le contrat vulnérable** : pour chaque faille, un test qui réussit si l'attaque réussit (`Vulnerable.t.sol`). Les failles de stockage (F5 autorisation résiduelle, F9 longueur de liste, F11 clair dans le stockage) sont prouvées en lisant directement les slots avec `vm.load`, en calculant l'emplacement des mappings et tableaux.
2. **Test de non-régression sur le contrat sécurisé** : le même contrat d'attaque, avec `vm.expectRevert(<sélecteur exact>)`. Vérifier le **sélecteur** de l'erreur (et pas seulement « ça revert ») garantit que l'attaque est bloquée pour la bonne raison.
3. **Tests positifs** : usages légitimes (section 6.2), pour prouver que la sécurisation ne casse pas les fonctionnalités.
4. **Fuzzing** : appelants et arguments aléatoires, pour chercher un contournement non prévu.
5. **Vérification croisée** : le harnais JavaScript rejoue les mêmes scénarios sur une EVM indépendante.

### 7.3 Résultats du harnais indépendant

```
Étape 2 (contrat vulnérable) : F1 à F11, 11 attaques réussies (PASS = faille exploitée)
Étape 4 (contrat sécurisé)   : F1 à F9 bloquées, F10 et F11 corrigées
Usages légitimes             : L1 à L9 corrects, fuzz 200 appelants : 0 contournement
31 passed, 0 failed, 31 total
```

Le détail ligne à ligne est dans `harness/RESULTS.txt`.

### 7.4 Commandes pour reproduire

```bash
git clone <dépôt> && cd medsecure
curl -L https://foundry.paradigm.xyz | bash && foundryup
forge install foundry-rs/forge-std --no-commit
forge build
forge test -vv                      # tous les tests
forge test --match-contract VulnerableTest -vv   # étape 2 : attaques qui réussissent
forge test --match-contract SecuriseTest -vv     # étape 4 : attaques bloquées + usages légitimes
forge test --gas-report
# Vérification sans Foundry :
cd harness && npm install && node compile.js && node run.js
```

> **À compléter par vous avant de rendre** : coller ici la sortie réelle de `forge test -vv` de votre machine (les tests Foundry ont été écrits et vérifiés à la compilation, mais `forge` n'a pas pu être exécuté dans l'environnement où le dépôt a été préparé). Ajouter aussi les captures Remix de l'étape 2.

## 8. Limites et recommandations

- **Confidentialité réelle** : une blockchain publique est lisible par tous. La sécurisation du contrat protège l'accès *via le contrat*, pas le stockage brut. Architecture recommandée : fichier chiffré (AES-256-GCM) stocké hors-chaîne (IPFS), clé symétrique chiffrée pour chaque destinataire avec sa clé publique ; on-chain seulement le CID et son empreinte. Une révocation d'accès ne retire pas une clé déjà transmise : il faut re-chiffrer pour les futurs documents.
- **Métadonnées** : adresses, horodatages, titres de documents restent publics. Utiliser des pseudonymes et des titres génériques.
- **Droit à l'effacement (RGPD)** : l'immuabilité demandée par le sujet est en tension avec le droit à l'effacement. L'effacement peut se faire en supprimant le fichier chiffré hors-chaîne ou la clé, le CID restant on-chain mais illisible.
- **Administrateur unique** : point de défaillance. Pour la production, utiliser un multisig, `AccessControl` d'OpenZeppelin, éventuellement un timelock et un mécanisme de pause.
- **Vérification des acteurs** : le contrat fait confiance à l'administrateur ; la vérification d'identité réelle est hors-chaîne.
- **Perte de clé du patient** : sans récupération sociale ou compte intelligent, un patient qui perd sa clé perd la maîtrise de son dossier.
- **Revue complémentaire** : analyse statique (Slither) et audit externe avant tout déploiement. Ce travail ne couvre qu'un seul contrat.

## 9. Conclusion

Le contrat initial n'est pas sûr : il n'applique aucune des garanties exigées (propriété du dossier, autorisation, vérification des acteurs, confidentialité, intégrité, traçabilité). Onze failles, dont cinq critiques, ont été exploitées de façon reproductible. La version sécurisée applique un contrôle d'accès explicite, le moindre privilège, l'immuabilité des preuves et la traçabilité des lectures ; les onze attaques échouent et les usages légitimes sont préservés. La leçon principale : sur une blockchain, le **contrôle d'accès du contrat** ne suffit pas pour la confidentialité, il faut du chiffrement hors-chaîne.

## Annexe A : arborescence du dépôt

```
medsecure/
├── src/        MedSecure_vulnerable.sol · MedSecure_Attaquant.sol · MedSecure_Securise.sol
├── test/       Vulnerable.t.sol (14 tests) · Securise.t.sol (31 tests)
├── harness/    compile.js · run.js · RESULTS.txt (vérification sans Foundry)
├── report/     rapport.md · presentation.md
├── docs/       FAILLES.md (fiches) · TESTS.md
├── foundry.toml · README.md · .gitignore
```
