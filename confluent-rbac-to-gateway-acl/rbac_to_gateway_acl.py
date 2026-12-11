#!/usr/bin/env python3
"""Sync Confluent Platform RBAC role bindings to Conduktor Gateway ACLs.

Reads RBAC role bindings for a set of principals and creates the equivalent
Kafka ACLs on the Gateway, so clients keep authenticating with their existing
Confluent Platform-issued mTLS certs while authorization is enforced by the
Gateway instead of Confluent's RBAC/MDS. Useful whenever clients move from
talking to Confluent directly to talking through the Gateway, and RBAC role
bindings need a Kafka-ACL equivalent on the Gateway side.

Role bindings can come from a YAML file (see examples/ for the shape) or be
queried live from Confluent Platform's Metadata Service (MDS) -- pick one via
RBAC_SOURCE. Either way they're normalized into the same internal shape
before reaching the mapping table, so the mapping and sync logic against the
Gateway never need to know which source was used.

The MDS queries hit two endpoints
(https://docs.confluent.io/platform/current/security/authorization/rbac/mds-api.html),
verified against Confluent Platform 8.1.0 + RBAC. Both response shapes differ
slightly from the API reference:

  - `POST /security/1.0/lookup/rolebindings/principal/{principal}` -- one
    principal's role bindings. Nests one level deeper than documented:
    `rolebindings.<principal>.<role>`, not `rolebindings.<role>`.
  - `POST /security/1.0/lookup/role/{roleName}` -- every principal holding
    that role. No trailing "/bindings" segment (that suffix returns 404).
    Response is a bare JSON list of principal strings.

ROLE_TO_ACL_OPS below is a default policy, not a fixed rule -- edit it per
deployment. As shipped, CREATE, DELETE, ALTER, ALTER_CONFIGS and
DESCRIBE_CONFIGS are never granted through the Gateway: resource lifecycle
and config stay governed on Confluent Platform only. Under this default,
ResourceOwner on Topic collapses to exactly DeveloperRead + DeveloperWrite --
intentional, not a mapping gap (see the role mapping table in the README).

Configuration is via environment variables so the same script runs against
any Gateway / cluster / client deployment without code changes:

    RBAC_SOURCE                 "file" (default) or "mds"

    -- RBAC_SOURCE=file --
    ROLE_BINDINGS_FILE          Path to the role-bindings YAML (required --
                                see examples/role-bindings.example.yaml
                                for the expected shape)
    SOURCE_KAFKA_CLUSTER_ID     If set, only role bindings scoped to this Confluent
                                kafka-cluster id are synced; others are skipped and
                                logged. Leave unset to sync everything in the file.

    -- RBAC_SOURCE=mds --
    MDS_URL                     Confluent Metadata Service base URL, e.g. https://mds:8091
    MDS_USERNAME / MDS_PASSWORD Basic auth credentials for the MDS query (a read-only
                                MDS user is enough -- this only looks up bindings, it
                                never writes any)
    MDS_CA_LOCATION             PEM CA certificate to verify MDS's TLS.
    MDS_VERIFY_TLS              "false" to skip verifying MDS's certificate entirely
                                (default "true"). Test environments only -- e.g. a
                                self-signed CA missing extensions MDS_CA_LOCATION
                                alone can't work around.
    SOURCE_KAFKA_CLUSTER_ID     Required in this mode: the Confluent kafka-cluster id
                                to query role bindings for.
    RBAC_PRINCIPALS             Optional. Comma-separated list of principals to sync,
                                e.g. "User:appSA,User:otherApp". If unset (the default),
                                every principal holding one of the roles in
                                ROLE_TO_ACL_OPS on this cluster is discovered
                                automatically and synced -- a full sync, not a
                                per-principal one. Set this only to narrow a run to
                                specific principals.

    GATEWAY_BOOTSTRAP_SERVERS   Gateway bootstrap, e.g. localhost:6969
    GATEWAY_SECURITY_PROTOCOL   Default: SSL
    GATEWAY_SSL_KEYSTORE_LOCATION   PKCS12 keystore for the ACL-admin identity
                                     (must be a Gateway superuser)
    GATEWAY_SSL_KEYSTORE_PASSWORD
    GATEWAY_SSL_CA_LOCATION      PEM CA certificate used to verify the Gateway
                                  (librdkafka's ssl.ca.location wants PEM, not a JKS
                                  truststore)

    ACL_SYNC_PRUNE               "true" to delete Gateway ACLs for a principal that
                                  are no longer implied by its role bindings.
                                  Default "false" -- extra ACLs are only logged,
                                  never silently deleted.
    ACL_SYNC_DRY_RUN             "true" to print the plan without calling the Gateway.

Usage:
    ROLE_BINDINGS_FILE=role-bindings.yaml \\
    GATEWAY_BOOTSTRAP_SERVERS=localhost:6969 \\
    GATEWAY_SSL_KEYSTORE_LOCATION=/path/to/acl-admin.keystore.p12 \\
    GATEWAY_SSL_KEYSTORE_PASSWORD=changeit \\
    GATEWAY_SSL_CA_LOCATION=/path/to/ca.crt \\
    python3 rbac_to_gateway_acl.py
"""
import logging
import os
import sys

import requests
import urllib3
import yaml
from confluent_kafka.admin import (
    AclBinding,
    AclBindingFilter,
    AclOperation,
    AclPermissionType,
    AdminClient,
    ResourcePatternType,
    ResourceType,
)

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger("rbac-to-gateway-acl")

# --- Default mapping policy: no CREATE / DELETE / ALTER / ALTER_CONFIGS /
# DESCRIBE_CONFIGS via the Gateway. Override per deployment as needed. ---
ROLE_TO_ACL_OPS = {
    "DeveloperRead": {
        "Topic": ["READ", "DESCRIBE"],
        "Group": ["READ"],
    },
    "DeveloperWrite": {
        "Topic": ["WRITE", "DESCRIBE"],
        "TransactionalId": ["WRITE", "DESCRIBE"],
        "Cluster": ["IDEMPOTENT_WRITE"],
    },
    "ResourceOwner": {
        "Topic": ["READ", "WRITE", "DESCRIBE"],
        "Group": ["READ", "DESCRIBE"],
    },
}

RESOURCE_TYPE_MAP = {
    "Topic": ResourceType.TOPIC,
    "Group": ResourceType.GROUP,
    "TransactionalId": ResourceType.TRANSACTIONAL_ID,
    # Kafka's ACL model calls this resource "Cluster"; librdkafka/confluent_kafka
    # names the same enum value BROKER. The conventional resource name for it
    # is the literal string "kafka-cluster".
    "Cluster": ResourceType.BROKER,
}
CLUSTER_RESOURCE_NAME = "kafka-cluster"

PATTERN_TYPE_MAP = {
    "LITERAL": ResourcePatternType.LITERAL,
    "PREFIXED": ResourcePatternType.PREFIXED,
}


def load_role_bindings_from_file(path):
    with open(path) as f:
        return yaml.safe_load(f)


def load_role_bindings_from_mds(mds_url, cluster_id, principals, auth, verify):
    """Query Confluent Platform's MDS for role bindings, one principal at a time.

    Normalizes MDS's response shape into the same
    {principal: {role: [{"resourcePatterns": [...], "scope": {...}}]}} shape
    load_role_bindings_from_file() produces, so downstream code (the mapping
    table, the diff against the Gateway) never needs to know which source was
    used.
    """
    role_bindings = {}
    for principal in principals:
        resp = requests.post(
            f"{mds_url}/security/1.0/lookup/rolebindings/principal/{requests.utils.quote(principal, safe='')}",
            json={"clusters": {"kafka-cluster": cluster_id}},
            auth=auth,
            verify=verify,
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()

        try:
            roles_for_principal = data["rolebindings"].get(principal, {})
            scope = data["scope"]
        except KeyError as e:
            raise RuntimeError(
                f"MDS response for {principal} doesn't have the expected "
                f"'rolebindings' / 'scope' keys -- got {sorted(data.keys())}. "
                "MDS's response shape may have changed since this was last "
                "verified (Confluent Platform 8.1.0); check "
                "load_role_bindings_from_mds() against a live query before "
                "trusting this path again."
            ) from e

        role_bindings[principal] = {
            role_name: [{"resourcePatterns": patterns, "scope": scope}]
            for role_name, patterns in roles_for_principal.items()
        }
    return role_bindings


def discover_principals_via_role(mds_url, role_name, cluster_id, auth, verify):
    """Find every principal holding `role_name` on this cluster, via MDS's
    role-scoped reverse lookup.

    Endpoint verified against Confluent Platform 8.1.0:
    POST /security/1.0/lookup/role/{roleName} (no trailing "/bindings" --
    that suffix returns 404). Response is a bare JSON list of
    fully-qualified principal strings, e.g.
    ["User:CN=...,OU=...,O=...,C=US"].
    """
    resp = requests.post(
        f"{mds_url}/security/1.0/lookup/role/{requests.utils.quote(role_name, safe='')}",
        json={"clusters": {"kafka-cluster": cluster_id}},
        auth=auth,
        verify=verify,
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, list):
        raise RuntimeError(
            f"unexpected response shape from role lookup for role {role_name!r}: "
            f"expected a JSON list of principals, got {type(data).__name__}"
        )
    return set(data)


def discover_all_principals(mds_url, cluster_id, auth, verify):
    """Every principal holding any role this script maps, on this cluster --
    what makes RBAC_SOURCE=mds a full sync by default rather than requiring
    a pre-enumerated principal list.
    """
    principals = set()
    for role_name in ROLE_TO_ACL_OPS:
        principals |= discover_principals_via_role(mds_url, role_name, cluster_id, auth, verify)
    return principals


def desired_acls_for_principal(principal, roles, source_cluster_id):
    """Expand {role: [resourcePattern...]} into a flat set of desired AclBindings."""
    desired = set()
    skipped_other_cluster = 0

    for role_name, bindings in roles.items():
        if role_name not in ROLE_TO_ACL_OPS:
            log.warning("  role %s has no ACL mapping defined, skipping", role_name)
            continue

        ops_by_resource_type = ROLE_TO_ACL_OPS[role_name]

        for binding in bindings:
            cluster_id = binding.get("scope", {}).get("clusters", {}).get("kafka-cluster")
            if source_cluster_id and cluster_id != source_cluster_id:
                skipped_other_cluster += len(binding["resourcePatterns"])
                continue

            for rp in binding["resourcePatterns"]:
                resource_type_name = rp["resourceType"]
                ops = ops_by_resource_type.get(resource_type_name)
                if not ops:
                    # e.g. ResourceOwner has no Cluster mapping -- expected, not an error
                    continue

                resource_type = RESOURCE_TYPE_MAP.get(resource_type_name)
                if resource_type is None:
                    log.warning("  unmapped resourceType %s, skipping", resource_type_name)
                    continue

                pattern_type = PATTERN_TYPE_MAP.get(rp["patternType"])
                if pattern_type is None:
                    log.warning("  unmapped patternType %s, skipping", rp["patternType"])
                    continue

                resource_name = rp["name"]
                if resource_type_name == "Cluster":
                    resource_name = CLUSTER_RESOURCE_NAME

                for op_name in ops:
                    desired.add(
                        (
                            resource_type,
                            resource_name,
                            pattern_type,
                            principal,
                            "*",  # host
                            AclOperation[op_name],
                            AclPermissionType.ALLOW,
                        )
                    )

    if skipped_other_cluster:
        log.info(
            "  skipped %d resourcePattern(s) scoped to a different kafka-cluster "
            "(SOURCE_KAFKA_CLUSTER_ID=%s)",
            skipped_other_cluster,
            source_cluster_id,
        )

    return desired


def acl_tuple_to_binding(t):
    resource_type, resource_name, pattern_type, principal, host, operation, permission = t
    return AclBinding(resource_type, resource_name, pattern_type, principal, host, operation, permission)


def existing_acls_for_principal(admin, principal):
    f = AclBindingFilter(
        ResourceType.ANY,
        None,
        ResourcePatternType.ANY,
        principal,
        None,
        AclOperation.ANY,
        AclPermissionType.ANY,
    )
    return {
        (b.restype, b.name, b.resource_pattern_type, b.principal, b.host, b.operation, b.permission_type)
        for b in admin.describe_acls(f).result()
    }


def main():
    rbac_source = os.environ.get("RBAC_SOURCE", "file")
    source_cluster_id = os.environ.get("SOURCE_KAFKA_CLUSTER_ID")
    prune = os.environ.get("ACL_SYNC_PRUNE", "false").lower() == "true"
    dry_run = os.environ.get("ACL_SYNC_DRY_RUN", "false").lower() == "true"

    bootstrap = os.environ["GATEWAY_BOOTSTRAP_SERVERS"]
    admin_conf = {
        "bootstrap.servers": bootstrap,
        "security.protocol": os.environ.get("GATEWAY_SECURITY_PROTOCOL", "SSL"),
        "ssl.keystore.location": os.environ["GATEWAY_SSL_KEYSTORE_LOCATION"],
        "ssl.keystore.password": os.environ["GATEWAY_SSL_KEYSTORE_PASSWORD"],
        # ACL-admin control channel, not a customer client path -- skip
        # hostname verification so this isn't coupled to whatever hostname
        # the Gateway's cert advertises.
        "ssl.endpoint.identification.algorithm": "none",
    }
    ca_location = os.environ.get("GATEWAY_SSL_CA_LOCATION")
    if ca_location:
        admin_conf["ssl.ca.location"] = ca_location

    if rbac_source == "file":
        role_bindings_file = os.environ["ROLE_BINDINGS_FILE"]
        log.info("Loading role bindings from %s", role_bindings_file)
        role_bindings = load_role_bindings_from_file(role_bindings_file)
    elif rbac_source == "mds":
        mds_ca = os.environ.get("MDS_CA_LOCATION")
        mds_verify_tls = os.environ.get("MDS_VERIFY_TLS", "true").lower() != "false"
        mds_url = os.environ["MDS_URL"]
        mds_auth = (os.environ["MDS_USERNAME"], os.environ["MDS_PASSWORD"])
        mds_verify = False if not mds_verify_tls else (mds_ca if mds_ca else True)
        if not source_cluster_id:
            raise ValueError("SOURCE_KAFKA_CLUSTER_ID is required when RBAC_SOURCE=mds")
        if not mds_verify_tls:
            log.warning("MDS_VERIFY_TLS=false -- not verifying MDS's certificate. Test environments only.")
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        explicit_principals = os.environ.get("RBAC_PRINCIPALS")
        if explicit_principals:
            principals = [p.strip() for p in explicit_principals.split(",") if p.strip()]
            log.info(
                "Querying MDS at %s for %d explicitly-listed principal(s) on cluster %s",
                mds_url, len(principals), source_cluster_id,
            )
        else:
            log.info(
                "RBAC_PRINCIPALS not set -- discovering every principal holding %s on cluster %s at %s",
                sorted(ROLE_TO_ACL_OPS), source_cluster_id, mds_url,
            )
            principals = sorted(discover_all_principals(mds_url, source_cluster_id, mds_auth, mds_verify))
            log.info("Discovered %d principal(s): %s", len(principals), principals)

        role_bindings = load_role_bindings_from_mds(
            mds_url=mds_url,
            cluster_id=source_cluster_id,
            principals=principals,
            auth=mds_auth,
            verify=mds_verify,
        )
    else:
        raise ValueError(f"unknown RBAC_SOURCE {rbac_source!r}, expected 'file' or 'mds'")

    admin = AdminClient(admin_conf)

    exit_code = 0
    for principal, roles in role_bindings.items():
        log.info("Principal %s", principal)
        desired = desired_acls_for_principal(principal, roles, source_cluster_id)
        existing = existing_acls_for_principal(admin, principal)

        to_create = desired - existing
        to_prune = existing - desired

        for t in sorted(to_create, key=str):
            log.info("  + %s %s %s %s", t[0].name, t[1], t[2].name, t[5].name)
        for t in sorted(to_prune, key=str):
            action = "- (pruning)" if prune else "! (extra, not pruned)"
            log.info("  %s %s %s %s %s", action, t[0].name, t[1], t[2].name, t[5].name)

        if dry_run:
            continue

        if to_create:
            bindings = [acl_tuple_to_binding(t) for t in to_create]
            futures = admin.create_acls(bindings)
            for binding, future in futures.items():
                try:
                    future.result()
                except Exception as e:
                    log.error("  failed to create ACL %s: %s", binding, e)
                    exit_code = 1

        if prune and to_prune:
            filters = [
                AclBindingFilter(t[0], t[1], t[2], t[3], t[4], t[5], t[6]) for t in to_prune
            ]
            futures = admin.delete_acls(filters)
            for f, future in futures.items():
                try:
                    future.result()
                except Exception as e:
                    log.error("  failed to delete ACL %s: %s", f, e)
                    exit_code = 1

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
