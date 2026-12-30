# Confluent RBAC to Gateway ACLs

Syncs Confluent Platform RBAC role bindings to Kafka ACLs on [Conduktor Gateway](https://docs.conduktor.io/gateway).

When clients move from connecting to Confluent Platform directly to connecting through Gateway, their authorization has to follow. This tool reads the existing role bindings and creates the equivalent ACLs on Gateway. Clients keep the same mTLS identities. Only the place where authorization is enforced changes.

## What's included

| Script | What it does |
|--------|--------------|
| `rbac_to_gateway_acl.py` | The sync. Reads role bindings from MDS or a YAML file and creates the matching ACLs on Gateway. Self-contained: you can share this one file on its own. |
| `list_role_bindings.py` | Lists role bindings from MDS, as text or JSON. Pass `--all-roles` to audit unmapped Confluent roles too. |
| `list_gateway_acls.py` | Lists ACLs on Gateway. Use it to check the result of a sync. |

## Requirements

- Python 3.11+
- `pip install -r requirements.txt`
- Access to Confluent MDS with a read-only user, or a YAML export of role bindings
- A Gateway identity that's a Gateway superuser, dedicated to ACL administration

## Quick start

1. Install the dependencies:

   ```sh
   pip install -r requirements.txt
   ```

2. Copy `examples/run_sync.example.sh` and fill in your MDS and Gateway details.
3. Run it. `ACL_SYNC_DRY_RUN` defaults to `true`, so it reads existing Gateway ACLs, prints the diff it would apply, and changes nothing (if `GATEWAY_BOOTSTRAP_SERVERS` is omitted in dry-run mode, it prints the desired ACLs offline without connecting to Gateway).
4. Review the plan, then run it again with `ACL_SYNC_DRY_RUN=false`.
5. Check the result (the helper scripts accept the same `MDS_*` and `GATEWAY_*` environment variables, so passwords don't need to be passed on the CLI):

   ```sh
   GATEWAY_SSL_KEYSTORE_PASSWORD=<password> python3 list_gateway_acls.py \
     --bootstrap-servers gateway.example.com:6969 \
     --keystore-location acl-admin.keystore.p12 \
     --ca-location gateway-ca.crt
   ```

## Sources

- **`RBAC_SOURCE=mds`**: queries Confluent's Metadata Service live. By default, it finds every principal holding a mapped role on `SOURCE_KAFKA_CLUSTER_ID` and syncs all of them. Set `RBAC_PRINCIPALS` to narrow it.
- **`RBAC_SOURCE=file`** (default): reads a YAML file. See `examples/role-bindings.example.yaml` for the format.

Both sources are normalized into the same shape before the mapping runs.

## Role mapping

The default mapping is `ROLE_TO_ACL_OPS` in `rbac_to_gateway_acl.py`. It's a policy, not a fixed rule, so edit it to fit your deployment.

| RBAC role | Resource | Gateway ACL operations |
|-----------|----------|------------------------|
| `DeveloperRead` | Topic | `READ`, `DESCRIBE` |
| `DeveloperRead` | Group | `READ`, `DESCRIBE` |
| `DeveloperWrite` | Topic | `WRITE`, `DESCRIBE` |
| `DeveloperWrite` | TransactionalId | `WRITE`, `DESCRIBE` |
| `DeveloperWrite` | Cluster | `IDEMPOTENT_WRITE` |
| `ResourceOwner` | Topic | `READ`, `WRITE`, `DESCRIBE` |
| `ResourceOwner` | Group | `READ`, `DESCRIBE` |
| `ResourceOwner` | TransactionalId | `WRITE`, `DESCRIBE` |

By default, the mapping never grants `CREATE`, `DELETE`, `ALTER`, `ALTER_CONFIGS` or `DESCRIBE_CONFIGS`. Creating and configuring resources stays governed on Confluent Platform. As a result, `ResourceOwner` collapses to `DeveloperRead` plus `DeveloperWrite` across `Topic`, `Group` and `TransactionalId`. That's intended.

Literal and prefixed resource patterns are both supported. All ACLs are `ALLOW` with host `*`.

## Behavior

- **Dry run by default**: `ACL_SYNC_DRY_RUN` defaults to `true`. Set `ACL_SYNC_DRY_RUN=false` to create or prune ACLs on Gateway.
- **Idempotent**: only missing ACLs are created. Running the sync twice changes nothing the second time.
- **Safe by default**: if a synced principal has ACLs on Gateway that none of its role bindings imply, they're logged, not deleted. Set `ACL_SYNC_PRUNE=true` to delete them. ACLs of principals outside the sync are logged during a full sync and never touched.
- **Skipped and logged**: roles with no mapping (for example `SystemAdmin`), resource types with no Kafka ACL mapping (for example `Subject`), and bindings scoped to another cluster.

## Configuration

All settings are environment variables. The script's docstring lists every one of them.

| Variable | Required | Description |
|----------|----------|-------------|
| `RBAC_SOURCE` | | `file` (default) or `mds` |
| `ROLE_BINDINGS_FILE` | with `file` | Path to the role-bindings YAML |
| `MDS_URL` | with `mds` | MDS base URL, for example `https://mds.example.com:8091` |
| `MDS_USERNAME` / `MDS_PASSWORD` | with `mds` | A read-only MDS user is enough |
| `MDS_CA_LOCATION` | | PEM CA to verify MDS's TLS certificate |
| `MDS_VERIFY_TLS` | | `false` skips TLS verification. Test environments only. |
| `SOURCE_KAFKA_CLUSTER_ID` | with `mds` | Confluent Kafka cluster id. With `file`, it filters bindings to this cluster. |
| `RBAC_PRINCIPALS` | | Comma-separated principals to limit the sync to |
| `GATEWAY_BOOTSTRAP_SERVERS` | unless offline dry run | For example `gateway.example.com:6969` |
| `GATEWAY_SECURITY_PROTOCOL` | | Default `SSL` |
| `GATEWAY_SSL_KEYSTORE_LOCATION` / `_PASSWORD` | with `SSL` | PKCS12 keystore of the ACL admin identity |
| `GATEWAY_SSL_CA_LOCATION` | | PEM CA to verify Gateway |
| `GATEWAY_SSL_ENDPOINT_IDENTIFICATION` | | `https` (default) verifies Gateway's TLS hostname; `none` skips hostname verification in test environments |
| `ACL_SYNC_DRY_RUN` | | Default `true`. Reads Gateway ACLs to print the diff without writing (or prints an offline plan if `GATEWAY_BOOTSTRAP_SERVERS` is unset). Set `false` to apply. |
| `ACL_SYNC_PRUNE` | | `true` deletes ACLs for synced principals that no role binding implies (default `false`) |

## Limitations

- Only `DeveloperRead`, `DeveloperWrite` and `ResourceOwner` are mapped. Audit a live MDS with `list_role_bindings.py --all-roles` before cutover to spot principals that only hold roles like `DeveloperManage` or `Operator`, and add roles to `ROLE_TO_ACL_OPS` if your deployment needs them.
- **Full revocation in MDS**: when `RBAC_SOURCE=mds` and `RBAC_PRINCIPALS` is unset, MDS discovery only returns principals that currently hold at least one mapped role. If a principal's last role binding is removed in MDS, its existing Gateway ACLs are reported as untracked rather than auto-deleted (so Gateway admin or out-of-band ACLs are never wiped). To prune a completely decommissioned principal, run once with `RBAC_PRINCIPALS=<principal> ACL_SYNC_PRUNE=true ACL_SYNC_DRY_RUN=false` (or leave an empty `<principal>: {}` entry in YAML mode).
- **`IDEMPOTENT_WRITE` on `Cluster`**: Confluent RBAC scopes `DeveloperWrite` to `Topic`, `TransactionalId` and `Subject`, not `Cluster`, so live MDS queries rarely emit a `Cluster` binding. Modern Kafka protocols (KIP-679) authorize idempotent producers via `WRITE` on any topic; add an explicit `Cluster` binding in YAML if an older client path requires `IDEMPOTENT_WRITE` on `kafka-cluster`.
- Principals are synced exactly as MDS reports them. If Gateway applies `ssl.principal.mapping.rules` that change the principal, check that both sides agree.
- MDS response shapes were verified against Confluent Platform 8.1.0. If a newer version changes them, the script stops with a clear error and doesn't sync anything partially.

## Tests

```sh
pip install -r requirements.txt pytest
pytest
```
