# Présentation : plan des diapositives et notes d'oral

Le diaporama complet est dans l'artefact Slides (16 diapositives). Ce fichier garde le plan et le texte à dire pour le dépôt Git.

## 1. MedSecure : audit et sécurisation d’un dossier médical décentralisé

Bonjour. Nous avons audité MedSecure, un système de partage de dossiers médicaux sur blockchain. Le plan : le contexte, les failles trouvées, les attaques qui réussissent, la version corrigée, puis les résultats des tests. Environ quinze minutes.

## 2. Un dossier médical où tout est public

MedSecure permet au patient de créer son dossier, d’accorder ou retirer l’accès à des professionnels de santé vérifiés, qui ajoutent des documents. Les priorités sont la confidentialité, l’intégrité et le contrôle d’accès. Or le contrat fourni compte dix fonctions publiques et aucun modificateur : n’importe quelle adresse peut tout appeler.

## 3. Quatre étapes, dans l’ordre

Chaque étape produit une preuve. L’audit donne des fiches, l’attaque prouve que chaque faille est exploitable, la correction les élimine, et le re-test rejoue exactement les mêmes attaques sur la version corrigée. Le même contrat attaquant sert aux deux versions.

## 4. Onze failles, dont cinq critiques

Nous avons classé les failles selon la gravité. Cinq sont critiques : elles compromettent directement la confidentialité, l’intégrité ou l’administration, sans aucun prérequis. Presque toutes relèvent du contrôle d’accès, la catégorie SC01 de l’OWASP Smart Contract Top 10. Attention : vérifiez la numérotation avec l’édition utilisée dans votre cours.

## 5. Les onze fiches de failles

Voici le tableau de synthèse. Les six premières correspondent au tableau de correspondance du sujet ; F7 à F11 sont des failles supplémentaires que nous avons trouvées : la prise d’administration, l’écrasement de dossier, les autorisations incohérentes, l’absence d’historique des accès et le contenu en clair. Les fiches complètes sont dans le rapport.

## 6. N’importe qui devient médecin vérifié

F1 est la faille la plus parlante. La fonction est publique, sans aucune vérification, et elle fixe estVerifie à vrai en dur. N’importe quelle adresse se déclare médecin ou hôpital et est immédiatement considérée comme vérifiée. Tout contrôle fondé sur le rôle devient inutile. Dans nos tests, l’attaquant obtient le rôle Médecin avec verifie égal à vrai.

## 7. Même protégé, le stockage reste public

Deux problèmes se cumulent. D’abord, lireDocuments ne vérifie rien. Ensuite, même si on la corrigeait, le texte est stocké en clair sur la blockchain : n’importe qui peut lire directement le slot de stockage. Nous l’avons prouvé avec un test qui lit le slot et retrouve le texte du diagnostic. La vraie protection est donc cryptographique : il faut stocker un chiffré, pas du clair.

## 8. Supprimer sans trace, effacer sans nettoyer

Pour F4, delete sur un élément de tableau le remet à zéro sans réduire le tableau, donc on obtient un trou silencieux et on perd même l’identité de l’auteur. Pour F5, delete sur une structure ne vide pas les mappings : l’autorisation du médecin survit. Nous l’avons vérifié en lisant le stockage avant et après la suppression.

## 9. Un scénario d’attaque complet

Le contrat MedSecure_Attaquant contient une fonction d’attaque par faille. Voici l’enchaînement le plus réaliste : l’attaquant se déclare médecin, injecte un faux document, puis lit et détruit. Chaque attaque est confirmée par un test qui réussit uniquement si la faille est exploitable. Les 11 sur 11 réussissent. Des captures Remix accompagnent le rapport.

## 10. Six principes de la version sécurisée

Nous n’avons pas changé ce que le contrat fait, seulement comment il le fait. Les types et signatures sont conservés, ce qui permet de rejouer le même contrat attaquant. Les erreurs sont des erreurs personnalisées, ce qui permet de tester le sélecteur exact et pas seulement un revert générique.

## 11. Seul l’administrateur enregistre un acteur

Voici la correction de F1. L’appel est réservé à l’administrateur, qui représente la vérification hors-chaîne : ordre des médecins, agrément. On refuse aussi l’adresse nulle, les rôles Aucun et Patient, et les noms vides. Résultat : un appel par une autre adresse revert avec NonAdmin.

## 12. Faille, correctif, erreur retournée

Ce tableau résume la correspondance demandée par le sujet : pour chaque faille, le correctif et l’erreur que renvoie maintenant le contrat. Le rapport détaille aussi pourquoi chaque solution élimine la faille.

## 13. Les mêmes attaques, avant et après

Le même contrat attaquant est rejoué contre la version corrigée. Sur la version vulnérable, onze failles sur onze sont exploitables ; sur la version sécurisée, aucune. Et nous avons vérifié que les professionnels autorisés continuent de travailler : ajout et lecture, révocation, acteur dé-vérifié puis rétabli, transfert d’administration.

## 14. Comment nous avons testé

Les tests Foundry vérifient le sélecteur exact de chaque erreur. Pour F5, F9 et F11 nous lisons directement le stockage avec vm.load. Le fuzzing cherche des contournements avec des appelants aléatoires. Un harnais indépendant rejoue les mêmes scénarios sur une autre EVM. Avant de présenter, lancez forge test et vérifiez que tout est vert sur votre machine.

## 15. Ce que le contrat ne règle pas seul

Soyons honnêtes sur les limites. Le contrôle d’accès du contrat ne cache pas les données stockées : il faut du chiffrement hors-chaîne. Les métadonnées restent publiques. L’immuabilité demandée par le sujet est en tension avec le droit à l’effacement. Et l’administrateur unique est un point de défaillance. Pour la production : multisig, analyse statique avec Slither et audit externe.

## 16. Le contrôle d’accès ne suffit pas : il faut aussi chiffrer

En résumé : le contrat initial n’appliquait aucune des garanties demandées. La version sécurisée applique un contrôle d’accès explicite, le moindre privilège, l’immuabilité des preuves et la traçabilité des lectures, et les onze attaques échouent. La leçon principale : sur une blockchain, le contrôle d’accès ne remplace pas le chiffrement. Merci, nous sommes prêts pour vos questions.
