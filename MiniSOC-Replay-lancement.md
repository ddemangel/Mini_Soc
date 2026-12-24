# MiniSOC Replay · Kit de lancement GitHub

## Présentation du dépôt

| Champ | Proposition |
|---|---|
| Nom | `mini-soc-replay` |
| Description | Compare two SSH blocking policies offline. Find newly affected logins and turn reviewed cases into GitHub regression tests. |
| Version | `v0.1.0` en préversion |
| Sujets | `ssh` · `devsecops` · `log-analysis` · `github-actions` · `regression-testing` · `python` · `blue-team` · `offline` |
| Visuel | `docs/replay.png` en anglais ou `docs/replay-fr.png` en français |
| Licence proposée | MIT, à valider avant publication |

## Annonce prête à publier en français

### Trois connexions touchées avant, trois après. Le déploiement est-il encore possible ?

Un administrateur abaisse le seuil de blocage de cinq à trois échecs SSH et réduit la durée du blocage de dix à deux minutes. Le bilan semble stable. Trois connexions réussies sur dix-huit tombent dans une fenêtre de blocage avec chaque règle.

En regardant les connexions une à une, la conclusion change. Deux sortent de la fenêtre et deux autres y entrent. Parmi elles, une connexion du compte de déploiement. Dans cet exemple fictif, les échecs qui déclenchent le blocage concernent un autre identifiant, depuis la même adresse.

J’ai créé **MiniSOC Replay** pour détecter ce genre de changement avant de modifier un serveur.

- Rejouer deux règles sur ses propres journaux SSH, hors ligne.
- Retrouver les accès concernés et vérifier le contexte avec l’équipe.
- Transformer un exemple validé en test de non-régression pour GitHub Actions.

Les journaux restent sur la machine. Le rapport interactif fonctionne en français et en anglais. Aucun accès administrateur ni service externe n’est nécessaire.

Pour essayer la démo depuis le dépôt, avec Python 3.10 ou plus récent, lancez `python3 -m soc demo --lang fr --out review` puis ouvrez `review/report.html`.

Je cherche des retours d’équipes qui administrent des VPS, des bastions ou des déploiements automatisés. Comment vérifiez-vous aujourd’hui qu’une règle plus stricte préservera les accès attendus ? Les retours d’expérience et les exemples fictifs sont les bienvenus. Gardez vos journaux réels privés.

## English GitHub release announcement

### Three SSH logins affected before. Three after. Would deployment still work?

In the MiniSOC Replay demo, a team lowers its failure threshold and shortens the block duration. Both rules overlap three successful logins. The total hides a change that matters. Two logins leave a simulated block and two others enter one, including a deployment account. Another username triggered the block on the same address.

**MiniSOC Replay** compares two policies against the same SSH logs and shows exactly which login records changed sides. It runs offline, produces an interactive English and French report and can turn reviewed cases into regression tests for GitHub Actions.

The included example is synthetic. The tool simulates a documented rule model and leaves the server untouched.

Run `python3 -m soc demo --out review` from the checkout and open `review/report.html`. Python 3.10+ and SQLite are sufficient.

If you run bastions, VPS fleets or automated deployments, how do you check that a proposed blocking rule preserves expected access? Feedback on the workflow and synthetic examples are welcome. Please keep production logs private.

---

## Notes privées de positionnement

**Public initial** — Administrateurs de VPS, petites équipes DevOps, hébergeurs et prestataires qui gèrent des comptes techniques depuis une adresse commune.

**Moment utile** — Une équipe modifie un seuil, la durée de blocage ou les méthodes comptées. Elle veut examiner les accès qui changeraient de statut avant d’accepter la modification.

| Indice public | Ce qu’il établit |
|---|---|
| [Fail2ban, signalement 4199](https://github.com/fail2ban/fail2ban/issues/4199) | Un utilisateur décrit en juin 2026 la perte d’accès SSH après plusieurs erreurs de mot de passe. |
| [Fail2ban, signalement historique 1263](https://github.com/fail2ban/fail2ban/issues/1263) | Un ancien cas documente des échecs successifs liés à plusieurs clés avant une authentification réussie. Le ticket est clos. |
| [CrowdSec, mode replay](https://docs.crowdsec.net/u/user_guides/replay_mode/) | Un outil existant sait rejouer des journaux historiques pour tester ses scénarios. |
| [Analyseur de journaux de fail2ban.dev](https://fail2ban.dev/logs/) | Un outil accessible dans le navigateur permet déjà d’estimer quelles adresses dépasseraient un seuil. |

La proposition à tester est la combinaison d’une comparaison événement par événement, d’un contrôle des comptes prioritaires et d’une réduction des cas vérifiée sur les deux règles. Ces sources attestent d’un problème opérationnel et de solutions voisines. Elles ne démontrent ni exclusivité mondiale ni volonté de payer.

### Mesurer l’intérêt après publication

Proposer à cinq administrateurs de faire un essai local sur une modification réelle. Ne collecter aucun journal. Demander uniquement si le rapport a modifié leur décision, s’ils ont pu confirmer l’identité du compte concerné, si un cas a été conservé dans leur CI et s’ils ont réutilisé l’outil lors du changement suivant. Le critère principal est l’utilisation répétée avant une modification.

### Publication depuis le Mac

L’archive est préparée sans historique Git, sans données réelles et sans identifiant de compte. Après extraction, ouvrir un terminal dans le dossier `mini-soc-replay`. Les commandes suivantes supposent Git et [GitHub CLI](https://cli.github.com/manual/gh_repo_create) installés. Vérifier la licence, l’adresse de commit et le compte GitHub avant de publier.

```bash
python3 -m unittest discover -v
git init -b main
git add .
git diff --cached --stat
git diff --cached --check
git config user.email
gh auth status
```

Les commandes suivantes créent le commit puis rendent le dépôt accessible à tous. Les exécuter uniquement après vérification des fichiers et du compte.

```bash
git commit -m "Release MiniSOC Replay 0.1.0"
gh repo create mini-soc-replay --public --source=. --remote=origin --push \
  --description "Compare two SSH blocking policies offline. Find newly affected logins and turn reviewed cases into GitHub regression tests."
gh repo edit --add-topic ssh --add-topic devsecops --add-topic log-analysis \
  --add-topic github-actions --add-topic regression-testing --add-topic python \
  --add-topic blue-team --add-topic offline
```

Une fois le dépôt en ligne, contrôler la première exécution de Replay checks, activer le [signalement privé des vulnérabilités](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) et préparer la préversion `v0.1.0` avec l’annonce de votre choix.
