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

```
