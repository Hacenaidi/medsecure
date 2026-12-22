# Fiches de failles (Étape 1)

Voir le tableau de synthèse et le contexte dans `report/rapport.md` §3.

## Fiches détaillées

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

