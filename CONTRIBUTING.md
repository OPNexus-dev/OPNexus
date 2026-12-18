# Contributing to OPNexus

Thanks for taking the time. OPNexus is a one-person project with real firewalls behind it, so small, focused, well-explained changes are the easiest to accept.

## Before you start

- **Bugs and questions:** open a [GitHub issue](https://github.com/OPNexus-dev/OPNexus/issues) with the version (shown on the login page), what you did, what you expected and what happened. Please leave out passwords, API keys and your internal addresses.
- **Security problems:** do not open an issue. Write privately to **security@opnexus.dev**, see [SECURITY.md](SECURITY.md).
- **New features:** please open an issue first and describe the problem you want to solve. Changes that write to firewalls need a design discussion before the code, because every write path must offer a preview, a confirmation and a way back.

## The agreement

OPNexus is licensed under the [AGPL-3.0](LICENSE). To contribute code, documentation or translations you must agree to the [Contributor License Agreement](CLA.md). It is short: you keep your copyright, and you allow the project to use your contribution, also under other licenses (for example a commercial license); in return the project promises to keep your contribution available under an open-source license. Agree once, by writing this sentence in your first pull request:

> I have read the OPNexus CLA version 1.0 and agree to it for this and all my future contributions.

Pull requests without it cannot be merged. If you write the code for an employer or client who has rights in it, ask them first; a company can also agree for all its staff by email to the maintainer.

Two more rules: do not include passwords, keys, other people's personal data or code that does anything hidden from the user. If an AI tool helped substantially, say so in the pull request (for example "Assisted-by: tool name"); you remain responsible for the result.

## Making a change

1. Fork the repository and create a branch for one change.
2. Keep the change small and in the style of the surrounding code. Do not reformat files you do not otherwise change.
3. Add or update tests:
   - Backend (`backend/`): `pytest` in `backend/tests`.
   - Frontend (`frontend/`): `npm run lint` and `npm test`.
   - Updater and CLI (`updater/`): the `test_*.py` files.
   Please say in the pull request what you ran. The full suite runs on a build host with several GB of free RAM, so a partial run is fine if you say which part.
4. Texts the user sees need both languages: add the keys to `frontend/lib/i18n/en.json` and `frontend/lib/i18n/de.json`. English is the source; if you do not speak German, say so and it will be translated.
5. User-visible changes get a line in `CHANGELOG.md` under "Unreleased".
6. In the pull request, describe what changed and why, and how you checked it. Changes that touch firewall writes: say which OPNsense version you tested against, or that you could not.

## What happens next

Contributions are reviewed when time allows; there is no fixed schedule. Accepted changes are released with the next version and credited in the changelog (as co-author of the release commit, if you give a name and address you want used). If a change does not fit the project's direction we will say so with a reason, and we will not hold it against you.

## Conduct

Be kind and be concrete. Disagree with the code, not the person.
