# Sentro: Contributor Code of Conduct

Solvyx ·  December 14, 2026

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

Never commit passwords, tokens, keys or personal data. Use anonymized or synthetic data in tests. Report vulnerabilities privately to \[security contact\], not in a public issue.

## AI-assisted contributions

AI tools are allowed. You are responsible for everything you submit: read it, understand it and test it.

## Reporting and enforcement

Report conduct concerns to \[conduct contact\]. Reports are handled discreetly. Depending on severity, maintainers may give a private warning, remove a contribution or restrict access to the project. Nobody will be penalized for reporting in good faith.
