# Sentro: Contributor Code of Conduct

**Solvyx Developement · December 14, 2026**

**Languages:** [English](#english) | [Italiano](#italiano) | [Français](#français)

> The English version is the authoritative version of this document. Translations are provided for accessibility and convenience.

---

# English

## Purpose and scope

This code sets out how we work together on Sentro. It applies to everyone who contributes code, documentation, reviews, issues or ideas, in the repository and in any project discussion.

## How we treat each other

- Be respectful and assume good intent.
- Critique the code and the decision, never the person.
- Explain your reasoning, and ask before assuming.
- Welcome questions, whatever the contributor's experience level.
- Own your mistakes and help fix them without assigning blame.

Harassment, discrimination, personal attacks and publishing others' private information are not acceptable.

## Before you start

Check for an existing issue, or open one that describes the problem and the proposed approach. Agree on the design first for large or breaking changes.

## Development setup

Sentro is a Python project managed with uv.

```bash
uv sync
uv run pytest
```

Add or update dependencies through uv, and commit `pyproject.toml` and `uv.lock` together.

## Making changes

- Work on a short-lived branch, not directly on the main branch.
- Keep each pull request focused on one change.
- Put source code in `src/` and tests in `tests/`.
- Add tests for new behavior, and a regression test for each bug fix.
- Update documentation when behavior changes.
- Write commit messages that say what changed and why.

## Pull requests and review

A pull request can be merged when:

- Its description explains the problem, the solution and how it was tested.
- The pytest suite passes in GitHub Actions.
- At least one other contributor has approved it.
- All blocking comments are resolved.

Reviewers respond within two working days, and mark comments as blocking or optional. Authors reply to every blocking comment.

## Security and data

Never commit passwords, tokens, keys or personal data. Use anonymized or synthetic data in tests. Report vulnerabilities privately to [security contact], not in a public issue.

## AI-assisted contributions

AI tools are allowed. You are responsible for everything you submit: read it, understand it and test it.

## Reporting and enforcement

Report conduct concerns to [conduct contact]. Reports are handled discreetly. Depending on severity, maintainers may give a private warning, remove a contribution or restrict access to the project. Nobody will be penalized for reporting in good faith.

---

# Italiano

## Scopo e ambito di applicazione

Questo codice definisce i principi che regolano la collaborazione all'interno di Sentro. Si applica a chiunque contribuisca al progetto attraverso codice, documentazione, revisioni, issue o idee, sia nel repository sia nelle discussioni relative al progetto.

## Come ci trattiamo

- Sii rispettoso e presumi sempre la buona fede degli altri.
- Critica il codice e le decisioni, mai le persone.
- Spiega le tue motivazioni e chiedi chiarimenti prima di fare supposizioni.
- Accogli le domande, indipendentemente dal livello di esperienza dei contributori.
- Assumiti la responsabilità dei tuoi errori e contribuisci a risolverli senza attribuire colpe.

Molestie, discriminazioni, attacchi personali e divulgazione di informazioni private altrui non sono accettabili.

## Prima di iniziare

Controlla se esiste già un'issue relativa al problema oppure aprine una descrivendo il problema e l'approccio proposto.

Per modifiche importanti o che introducono cambiamenti incompatibili, concorda prima la progettazione con gli altri contributori.

## Configurazione dell'ambiente di sviluppo

Sentro è un progetto Python gestito con uv.

```bash
uv sync
uv run pytest
```

Aggiungi o aggiorna le dipendenze tramite uv e includi sempre `pyproject.toml` e `uv.lock` nello stesso commit.

## Realizzazione delle modifiche

- Lavora su un branch temporaneo, senza modificare direttamente il branch principale (`main`).
- Mantieni ogni Pull Request focalizzata su una singola modifica.
- Inserisci il codice sorgente nella directory `src/` e i test nella directory `tests/`.
- Aggiungi test per ogni nuova funzionalità e un test di regressione per ogni correzione di bug.
- Aggiorna la documentazione quando cambia il comportamento del progetto.
- Scrivi messaggi di commit che descrivano cosa è stato modificato e perché.

## Pull Request e revisione del codice

Una Pull Request può essere integrata quando:

- La descrizione spiega il problema, la soluzione adottata e come è stata testata.
- La suite di test pytest viene superata in GitHub Actions.
- Almeno un altro contributore ha approvato la modifica.
- Tutti i commenti bloccanti sono stati risolti.

I revisori rispondono entro due giorni lavorativi e indicano chiaramente se i commenti sono bloccanti oppure facoltativi. Gli autori devono rispondere a tutti i commenti bloccanti.

## Sicurezza e dati

Non inserire mai password, token, chiavi di accesso o dati personali nel repository. Utilizza dati anonimizzati o sintetici nei test.

Segnala le vulnerabilità privatamente al contatto di sicurezza indicato (`[security contact]`), non attraverso un'issue pubblica.

## Contributi assistiti dall'intelligenza artificiale

L'utilizzo di strumenti di intelligenza artificiale è consentito. Sei responsabile di tutto ciò che invii: leggilo, comprendilo e testalo.

## Segnalazioni e applicazione del codice

Segnala eventuali problemi di condotta al referente indicato (`[conduct contact]`). Le segnalazioni saranno gestite con discrezione.

A seconda della gravità della situazione, i maintainer possono:

- Inviare un avvertimento privato.
- Rimuovere un contributo.
- Limitare l'accesso al progetto.

Nessuno sarà penalizzato per aver effettuato una segnalazione in buona fede.

---

# Français

## Objectif et champ d'application

Ce code définit les principes qui régissent notre collaboration au sein de Sentro. Il s'applique à toute personne contribuant au projet par du code, de la documentation, des revues, des issues ou des idées, que ce soit dans le dépôt ou dans les discussions relatives au projet.

## Comment nous nous traitons mutuellement

- Faites preuve de respect et présumez de la bonne foi des autres.
- Critiquez le code et les décisions, jamais les personnes.
- Expliquez votre raisonnement et demandez des précisions avant de tirer des conclusions.
- Accueillez les questions, quel que soit le niveau d'expérience des contributeurs.
- Assumez vos erreurs et participez à leur résolution sans chercher à rejeter la faute sur autrui.

Le harcèlement, la discrimination, les attaques personnelles et la divulgation d'informations privées concernant autrui ne sont pas acceptables.

## Avant de commencer

Vérifiez s'il existe déjà une issue concernant le problème ou ouvrez-en une décrivant le problème et l'approche proposée.

Pour les modifications importantes ou susceptibles d'introduire des changements incompatibles, convenez d'abord de la conception avec les autres contributeurs.

## Configuration de l'environnement de développement

Sentro est un projet Python géré avec uv.

```bash
uv sync
uv run pytest
```

Ajoutez ou mettez à jour les dépendances à l'aide de uv et incluez toujours `pyproject.toml` et `uv.lock` dans le même commit.

## Réalisation des modifications

- Travaillez sur une branche temporaire, sans modifier directement la branche principale (`main`).
- Veillez à ce que chaque Pull Request porte sur une seule modification.
- Placez le code source dans le répertoire `src/` et les tests dans le répertoire `tests/`.
- Ajoutez des tests pour chaque nouvelle fonctionnalité et un test de régression pour chaque correction de bug.
- Mettez à jour la documentation lorsque le comportement du projet change.
- Rédigez des messages de commit qui expliquent ce qui a été modifié et pourquoi.

## Pull Requests et revue du code

Une Pull Request peut être fusionnée lorsque :

- Sa description explique le problème, la solution adoptée et la manière dont elle a été testée.
- La suite de tests pytest réussit dans GitHub Actions.
- Au moins un autre contributeur a approuvé la modification.
- Tous les commentaires bloquants ont été résolus.

Les personnes chargées de la revue répondent dans un délai de deux jours ouvrables et indiquent clairement si leurs commentaires sont bloquants ou facultatifs. Les auteurs doivent répondre à tous les commentaires bloquants.

## Sécurité et données

Ne commitez jamais de mots de passe, de jetons, de clés d'accès ou de données personnelles. Utilisez des données anonymisées ou synthétiques dans les tests.

Signalez les vulnérabilités en privé au contact de sécurité indiqué (`[security contact]`), et non dans une issue publique.

## Contributions assistées par l'intelligence artificielle

L'utilisation d'outils d'intelligence artificielle est autorisée. Vous êtes responsable de tout ce que vous soumettez : lisez-le, comprenez-le et testez-le.

## Signalements et application du code

Signalez tout problème de conduite au référent indiqué (`[conduct contact]`). Les signalements seront traités avec discrétion.

Selon la gravité de la situation, les mainteneurs peuvent :

- Adresser un avertissement privé.
- Supprimer une contribution.
- Restreindre l'accès au projet.

Personne ne sera sanctionné pour avoir effectué un signalement de bonne foi.
