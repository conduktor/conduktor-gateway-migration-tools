# Confluent RBAC to Gateway ACLs

Syncs Confluent Platform RBAC role bindings to Kafka ACLs on [Conduktor Gateway](https://docs.conduktor.io/gateway).

When clients move from connecting to Confluent Platform directly to connecting through Gateway, their authorization has to follow. This tool reads the existing role bindings and creates the equivalent ACLs on Gateway. Clients keep the same mTLS identities. Only the place where authorization is enforced changes.

## What's included

| Script | What it does |
|--------|--------------|
| `rbac_to_gateway_acl.py` | The sync. Reads role bindings from MDS or a YAML file and creates the matching ACLs on Gateway. Self-contained: you can share this one file on its own. |
| `list_role_bindings.py` | Lists role bindings from MDS, as text or JSON. Use it to see what will be synced. |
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
3. Run it. It defaults to dry run, so it prints the ACLs it would create and changes nothing.
4. Review the plan, then run it again with `ACL_SYNC_DRY_RUN=false`.
5. Check the result:

   ```sh
   python3 list_gateway_acls.py --bootstrap-servers gateway:6969 \
     --keystore-location acl-admin.keystore.p12 --keystore-password <password> \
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
| `DeveloperRead` | Group | `READ` |
| `DeveloperWrite` | Topic | `WRITE`, `DESCRIBE` |
| `DeveloperWrite` | TransactionalId | `WRITE`, `DESCRIBE` |
| `DeveloperWrite` | Cluster | `IDEMPOTENT_WRITE` |
| `ResourceOwner` | Topic | `READ`, `WRITE`, `DESCRIBE` |
| `ResourceOwner` | Group | `READ`, `DESCRIBE` |

By default, the mapping never grants `CREATE`, `DELETE`, `ALTER`, `ALTER_CONFIGS` or `DESCRIBE_CONFIGS`. Creating and configuring resources stays governed on Confluent Platform. As a result, `ResourceOwner` on a topic gives the same access as `DeveloperRead` plus `DeveloperWrite`. That's intended.

Literal and prefixed resource patterns are both supported. All ACLs are `ALLOW` with host `*`.

## Behavior

- **Idempotent**: only missing ACLs are created. Running the sync twice changes nothing the second time.
- **Safe by default**: if a synced principal has ACLs on Gateway that none of its role bindings imply, they're logged, not deleted. Set `ACL_SYNC_PRUNE=true` to delete them. ACLs of principals outside the sync are never touched.
- **Skipped and logged**: roles with no mapping (for example `SystemAdmin`), resource types with no mapping (for example `Subject`), and bindings scoped to another cluster.

## Configuration

All settings are environment variables. The script's docstring lists every one of them.

| Variable | Required | Description |
|----------|----------|-------------|
| `RBAC_SOURCE` | | `file` (default) or `mds` |
| `ROLE_BINDINGS_FILE` | with `file` | Path to the role-bindings YAML |
| `MDS_URL` | with `mds` | MDS base URL, for example `https://mds:8091` |
| `MDS_USERNAME` / `MDS_PASSWORD` | with `mds` | A read-only MDS user is enough |
| `MDS_CA_LOCATION` | | PEM CA to verify MDS's TLS certificate |
| `MDS_VERIFY_TLS` | | `false` skips TLS verification. Test environments only. |
| `SOURCE_KAFKA_CLUSTER_ID` | with `mds` | Confluent Kafka cluster id. With `file`, it filters bindings to this cluster. |
| `RBAC_PRINCIPALS` | | Comma-separated principals to limit the sync to |
| `GATEWAY_BOOTSTRAP_SERVERS` | yes | For example `gateway:6969` |
| `GATEWAY_SECURITY_PROTOCOL` | | Default `SSL` |
| `GATEWAY_SSL_KEYSTORE_LOCATION` / `_PASSWORD` | yes | PKCS12 keystore of the ACL admin identity |
| `GATEWAY_SSL_CA_LOCATION` | | PEM CA to verify Gateway |
| `ACL_SYNC_DRY_RUN` | | `true` prints the plan without calling Gateway |
| `ACL_SYNC_PRUNE` | | `true` deletes ACLs that no role binding implies |

## Limitations

- Only `DeveloperRead`, `DeveloperWrite` and `ResourceOwner` are mapped. Add other roles to `ROLE_TO_ACL_OPS` if you need them.
- Principals are synced exactly as MDS reports them. If Gateway applies `ssl.principal.mapping.rules` that change the principal, check that both sides agree.
- MDS response shapes were verified against Confluent Platform 8.1.0. If a newer version changes them, the script stops with a clear error and doesn't sync anything partially.

## Tests

```sh
pip install -r requirements.txt pytest
pytest
```
