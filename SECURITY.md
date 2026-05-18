# Security policy

## Intended use

This repository provides **authorized lab-only** load-testing tools. Use them only on systems you own or have **explicit written permission** to test. Misuse against third parties is prohibited and may be illegal.

Built-in guardrails (environment checks, allowlists, concurrency/duration caps) are **not** a substitute for authorization and operational judgment.

## Reporting vulnerabilities

If you find a security issue in this codebase (memory safety bug, auth bypass in guardrails, credential leak in defaults, etc.):

1. **Do not** open a public issue with exploit details.
2. Open a **private** security advisory on GitHub (Repository → Security → Advisories), or contact the maintainer through your usual channel.
3. Include reproduction steps, affected binary/feature, and impact.

We will acknowledge reports in a reasonable timeframe and coordinate disclosure.

## Lab secrets

Never commit:

- `infra/ansible/group_vars/targets/connection.secret.yml`
- `infra/ansible/.ssh/*` private keys
- `allowlist.txt` with production hostnames (use `allowlist.example.txt` as a template)
- `.env` files

Defaults in `infra/ansible/group_vars/targets/lab.yml` are **lab placeholders**; override Grafana and SSH credentials before any shared environment.
