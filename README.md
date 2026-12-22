# MedSecure : audit et sécurisation d'un dossier médical décentralisé

Projet du module *Sécurité Blockchain et Contrats Intelligents*.
**Ne jamais déployer `MedSecure_vulnerable.sol` ni l'attaquant sur un réseau principal.**

## Contenu
| Chemin | Rôle |
|---|---|
| `src/MedSecure_vulnerable.sol` | Contrat fourni (11 failles) |
| `src/MedSecure_Attaquant.sol` | Étape 2 : un scénario d'attaque par faille |
| `src/MedSecure_Securise.sol` | Étape 3 : version corrigée |
| `test/Vulnerable.t.sol` | Étape 2 : prouve que les attaques réussissent (14 tests) |
| `test/Securise.t.sol` | Étape 4 : attaques bloquées, usages légitimes, fuzzing (31 tests) |
| `harness/` | Vérification croisée sans Foundry (solc + ganache), `RESULTS.txt` |
| `report/rapport.md` | Rapport complet (fiches, scénarios, tableaux avant/après) |
| `report/presentation.md` | Plan et texte du diaporama + notes d'oral |
| `docs/` | `FAILLES.md` (fiches), `TESTS.md` (méthode de test) |

## Démarrage
```bash
forge install foundry-rs/forge-std --no-commit
forge build
forge test -vv
```
Voir `docs/TESTS.md` pour le détail.

## Résumé des failles
F1 enregistrement d'acteur libre · F2 lecture publique · F3 ajout non autorisé · F4 suppression de document · F5 suppression de dossier · F6 vérification modifiable · F7 prise d'administration · F8 écrasement de dossier · F9 autorisations incohérentes · F10 pas d'historique d'accès · F11 contenu en clair.

## Historique Git recommandé
```
git init && git add . 
git commit -m "chore: contrat vulnérable fourni + foundry.toml"
git commit -m "audit: fiches de failles F1-F11"
git commit -m "attack: contrat attaquant + tests Vulnerable.t.sol"
git commit -m "fix: MedSecure_Securise.sol"
git commit -m "test: Securise.t.sol (attaques bloquées, légitimes, fuzz)"
git commit -m "docs: rapport, présentation, README"
```
