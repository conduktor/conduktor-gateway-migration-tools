# CLAUDE.md

## What this repo is

Public collection of small, standalone tools that help move Kafka workloads behind Conduktor Gateway: authorization, configuration and client setup, from Confluent Platform today and from other sources (Amazon MSK, Apache Kafka, Confluent Cloud) later.

The repo is **public**. Everything committed here is visible to anyone.

## Layout

- One top-level folder per tool, named `<source>-<what>-to-gateway-<what>` (for example `confluent-rbac-to-gateway-acl/`).
- Each tool folder has its own `README.md`, `requirements.txt`, `examples/` and `tests/`.
- Tools don't import from each other or from shared code. A customer must be able to take one folder, or even one file, and run it on its own.
- Root files: `README.md` (tool index), `LICENSE` (Apache 2.0, don't edit), `ruff.toml`, `.github/workflows/ci.yml`.

## Tools

### confluent-rbac-to-gateway-acl

Syncs Confluent Platform RBAC role bindings to Kafka ACLs on Gateway.

- `rbac_to_gateway_acl.py`: the sync. Must stay self-contained (no local imports) so it can be shared as a single file. Configured only through environment variables, documented in its docstring.
- `list_role_bindings.py`, `list_gateway_acls.py`: read-only helpers with argparse CLIs.
- `ROLE_TO_ACL_OPS` is the mapping policy. By design it never grants `CREATE`, `DELETE`, `ALTER`, `ALTER_CONFIGS` or `DESCRIBE_CONFIGS`. Changing that is a policy change: call it out explicitly in the PR and update the README mapping table and the tests.
- The MDS response shapes were verified against Confluent Platform 8.1.0 and differ from Confluent's API reference. Don't "fix" the parsing to match the docs without testing against a live MDS.

## Commands

Run from a tool folder, for example `cd confluent-rbac-to-gateway-acl`:

```sh
pip install -r requirements.txt pytest ruff
ruff check .        # uses the root ruff.toml
pytest -q
```

CI runs the same lint and tests on Python 3.11, 3.12 and 3.13 for every PR. A new tool needs its own CI job.

## Rules

- **No customer data, ever.** No real principals, DNs, topic names, hostnames, cluster ids or company names, even in examples, tests or comments. Use generic names (`payments-app`, `mds.example.com`, `my-kafka-cluster-id`).
- **No secrets.** No license keys, passwords, keystores, keys or certificates. Placeholders only (`<password>`). `.gitignore` blocks common key and keystore files, but don't rely on it.
- **No internal references.** Don't mention private repos, Linear tickets, Slack channels or internal URLs in code, docs or commit messages.
- **Safe by default.** Every tool that writes needs a dry-run mode and must not delete anything unless explicitly asked (see `ACL_SYNC_PRUNE`).
- **Tests.** Unit tests must run without network access: mock MDS and Gateway calls. New mapping rules or behaviors need a test.
- **Python 3.11+**, dependencies kept minimal and listed in the tool's `requirements.txt`.

## Git workflow

- `main` only changes through PRs. One branch per change, CI must be green, at least one review before merging.
- Conventional commits: `feat(<tool>): ...`, `fix(<tool>): ...`, `docs: ...`, `ci: ...`, `test: ...`.
- When behavior or settings change, update the tool's README in the same PR.
