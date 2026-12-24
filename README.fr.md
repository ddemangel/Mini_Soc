# MiniSOC Replay

**Quelles connexions SSH réussies tomberaient dans une période de blocage si tu changeais la règle ?**

Compare deux réglages sur les mêmes journaux. Retrouve les connexions qui changent de statut et transforme les cas vérifiés en tests de non-régression pour GitHub.

[English](README.md) · [Modèle de décision](docs/model.md) · [Intégration GitHub](docs/ci.md) · [Confidentialité](SECURITY.md)

Dans la démo, les deux règles touchent **3 connexions sur 18**. Le total est inchangé. Pourtant, deux connexions sortent du blocage et deux autres y entrent. L’une concerne le compte de déploiement.

![Comparaison des deux règles sur des données fictives](docs/replay-fr.png)

## Lancer la démonstration

Depuis la racine du projet, utilise Python 3.10 ou plus récent avec SQLite. Aucune dépendance externe à l’exécution, aucun accès administrateur et aucune connexion réseau ne sont nécessaires.

```bash
python3 -m soc demo --lang fr --out review
```

Ouvre `review/report.html` dans ton navigateur. Sélectionne **Entrées** puis **E0004**. Trois échecs sur un autre identifiant déclenchent un blocage simulé. Trente secondes plus tard, le compte de déploiement réussit sa connexion par clé publique. Avec la règle proposée, cette connexion tombe dans la fenêtre de blocage. Vérifie en priorité si ces comptes utilisent une même adresse de sortie.

| Démonstration | Référence | Proposition |
|---|---:|---:|
| Seuil d’échecs en cinq minutes | 5 | 3 |
| Durée du blocage | 10 min | 2 min |
| Blocages simulés | 4 | 6 |
| Échecs ultérieurs pendant un blocage | 12 | 21 |
| Succès pendant un blocage | 3 | 3 |

Un succès seul ne prouve ni la légitimité de l’accès ni une compromission. L’outil met en évidence des événements à vérifier. Il n’applique aucune règle au serveur.

## Protéger un accès lors des prochaines modifications

Le premier test ci-dessous échoue volontairement avec le code 1. La règle révisée passe les deux cas avec le code 0. Les paramètres de démonstration servent uniquement à illustrer la décision.

```bash
python3 -m soc guard --policy soc/examples/candidate.json review/cases/*.case.json
python3 -m soc guard --policy soc/examples/revised.json review/cases/*.case.json
```

Pour préparer des exemples utiles à une équipe, la commande suivante retire les échecs superflus et arrondit les délais. Elle rejoue chaque cas et exige que les deux règles conservent leurs décisions respectives.

```bash
python3 -m soc distill review/cases/*.case.json \
  --baseline soc/examples/baseline.json \
  --candidate soc/examples/candidate.json \
  --out patterns
```

Relis chaque cas avant tout partage. Les horaires relatifs et les méthodes d’authentification peuvent rester reconnaissables. La réduction garantit les résultats des deux règles testées. Une troisième règle peut réagir différemment. Conserve les journaux et les tests originaux en privé pour refaire une comparaison complète.

## Analyser tes propres journaux

Place les copies autorisées dans un répertoire privé. Adapte les [fichiers de règles](soc/examples/) au changement prévu. Pour les dates courtes, précise l’année et le décalage horaire appropriés.

```bash
python3 -m soc compare private/auth.log.1.gz private/auth.log \
  --year 2026 --offset +01:00 --lang fr \
  --baseline private/current.json --candidate private/proposed.json \
  --protect-file private/accounts.json --gate protected \
  --locate --out private/review-01
```

Le fichier des comptes prioritaires contient une liste JSON telle que `["deploy", "backup"]`. Les noms sont sensibles à la casse. L’option `--locate` affiche dans le terminal le numéro du fichier d’entrée et la ligne de chaque exemple retenu. L’option `--exclude` retire entièrement un réseau du calcul.

| Code | Signification pour la comparaison |
|---:|---|
| 0 | Rapport généré sans contrôle bloquant ou contrôle réussi |
| 1 | Nouvel impact correspondant au contrôle demandé |
| 2 | Erreur de lecture, paramètres invalides ou aucune donnée SSH exploitable |
| 3 | Données insuffisantes pour conclure avec le contrôle activé |

Avec `--gate new`, toute nouvelle connexion touchée bloque la validation. Avec `--gate protected`, le critère porte sur les comptes prioritaires. Chaque compte demandé doit avoir au moins un succès observé. Le contrôle utilise toutes les observations retenues. Le rapport affiche jusqu’à 16 exemples par catégorie.

## Utilisation et limites

Le logiciel accepte les dates ISO, les dates courtes syslog, les exports JSON du journal système, les fichiers gzip et l’entrée standard. Les événements sont triés sur disque par hôte et IP. Le rapport HTML bilingue, le JSON, le résumé Markdown et les cas sont générés localement. Les messages du terminal et le résumé Markdown sont en anglais.

Les fenêtres de blocage constituent une simulation. Les filtres réels, la collecte des journaux, les sessions déjà ouvertes et les délais réseau peuvent modifier le résultat. Cette version ne reproduit pas l’intégralité de Fail2ban ou de CrowdSec. Les fichiers d’une rotation ne doivent pas se chevaucher.

Le mode historique `python3 -m soc scan auth.log access.log` conserve le tri SSH et HTTP. Il affiche les adresses sources localement. Avec `--valider`, les décisions retenues sont désormais enregistrées dans un fichier JSON privé. La génération de scripts de pare-feu a été retirée.

## Vérifier le projet

```bash
python3 -m unittest discover -v
python3 tools/benchmark.py --lines 200000
```

Pour installer la commande `mini-soc` dans un environnement virtuel, lance `python3 -m pip install .`. L’installation peut télécharger des outils de compilation. L’exécution depuis le dossier du projet fonctionne hors ligne.

**Version préliminaire 0.1.0** · [Validation](docs/validation.md) · [Licence MIT](LICENSE)
