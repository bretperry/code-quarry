# Security policy

## Reporting a vulnerability

Please report it privately through GitHub's advisory form: **Security → Report a vulnerability** on this repository (https://github.com/bretperry/code-quarry/security/advisories/new). Please don't open a public issue.

Of particular interest: any way for quarry to store or print a secret that redaction should have caught, read a file outside the repo, or follow a symlink out of it.

You'll get a reply within a week. Fixes ship in a patch release, and the advisory credits you unless you prefer otherwise.

## Supported versions

Only the latest release gets fixes.

## Scope

quarry redacts detected secrets from what it stores and prints. It doesn't stop other tools from reading files directly; see "Pair it with your agent's permissions" in the README.
