# Comment les tests ont été conçus et exécutés

## Principe
Même contrat d'attaque (`MedSecure_Attaquant`), même interface (`IMedSecure`), deux cibles :
- `MedSecure` (vulnérable) : un test est **vert quand l'attaque réussit** (`test/Vulnerable.t.sol`).
- `MedSecure_Securise` : un test est **vert quand l'attaque est bloquée avec la bonne erreur** (`test/Securise.t.sol`, `vm.expectRevert(<sélecteur>)`).

## Couverture
| Fichier | Tests | Contenu |
|---|---|---|
| `test/Vulnerable.t.sol` | 14 | F1 à F11 (dont variantes F3, F6, F9) ; F5, F9, F11 prouvées via `vm.load` (lecture directe du stockage) |
| `test/Securise.t.sol` | 31 | 15 attaques bloquées, 11 usages légitimes, 5 tests de fuzzing (1000 exécutions) |

## Commandes
```bash
forge install foundry-rs/forge-std --no-commit
forge test -vv
forge test --match-contract VulnerableTest -vv
forge test --match-contract SecuriseTest -vv
forge test --gas-report
forge coverage --report summary
```

## Vérification sans Foundry (`harness/`)
`node compile.js && node run.js` compile les trois contrats avec solc 0.8.20 (npm) et exécute 31 scénarios équivalents sur une EVM en mémoire (ganache). Sortie attendue : `31 passed, 0 failed`. Résultat enregistré dans `harness/RESULTS.txt`.

## Statut honnête
Les fichiers de test Foundry ont été **vérifiés à la compilation** (solc 0.8.20), mais `forge` n'a pas pu être exécuté dans l'environnement de préparation. Lancez `forge test` et collez la sortie dans le rapport (section 7). Si un test échoue, corrigez-le avant de rendre.
