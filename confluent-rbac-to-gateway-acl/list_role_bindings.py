#!/usr/bin/env python3
"""List Confluent Platform RBAC role bindings.

Standalone diagnostic: point it at MDS to see what role bindings exist,
human-readable or as JSON. Reuses load_role_bindings_from_mds() and
discover_all_principals() from rbac_to_gateway_acl.py -- same endpoints,
no second implementation to drift.

With no --principal given, every principal holding a mapped role is
discovered and listed, matching the sync script's own default full-sync
scope. Pass --all-roles to audit principals holding any predefined
Confluent RBAC role (including unmapped ones like DeveloperManage or
Operator), --role (repeatable) to query specific roles, or --principal
(repeatable) to narrow to explicit principals.

Flags fall back to the same MDS_* / SOURCE_KAFKA_CLUSTER_ID environment
variables rbac_to_gateway_acl.py uses, so credentials don't need to be
passed on the command line.

Usage:
    MDS_PASSWORD=<password> python3 list_role_bindings.py \\
        --mds-url https://mds.example.com:8091 \\
        --username <mds-user> \\
        --kafka-cluster-id <id> \\
        [--all-roles | --role DeveloperManage] \\
        [--principal User:appSA [--principal User:otherApp]] \\
        [--ca-cert /path/to/ca.crt] [--insecure] [-o json|human]
"""
import argparse
import json
import os
import sys

import rbac_to_gateway_acl as _mod
import requests
import urllib3

CONFLUENT_PREDEFINED_ROLES = (
    "SystemAdmin",
    "SecurityAdmin",
    "AuditAdmin",
    "UserAdmin",
    "ClusterAdmin",
    "Operator",
    "ResourceAdmin",
    "ResourceOwner",
    "DeveloperManage",
    "DeveloperRead",
    "DeveloperWrite",
)


def print_human(role_bindings):
    for principal, roles in role_bindings.items():
        print(principal)
        if not roles:
            print("  (no role bindings on this cluster)")
            continue
        for role_name, bindings in roles.items():
            for binding in bindings:
                for rp in binding["resourcePatterns"]:
                    print(f"  {role_name:<16} {rp['resourceType']:<15} {rp['patternType']:<10} {rp['name']}")


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mds-url", default=os.environ.get("MDS_URL"), help="e.g. https://mds:8091 (or $MDS_URL)")
    parser.add_argument("--username", default=os.environ.get("MDS_USERNAME"), help="MDS username (or $MDS_USERNAME)")
    parser.add_argument("--password", default=os.environ.get("MDS_PASSWORD"), help="MDS password (or $MDS_PASSWORD)")
    parser.add_argument(
        "--kafka-cluster-id",
        default=os.environ.get("SOURCE_KAFKA_CLUSTER_ID"),
        help="Confluent kafka-cluster id (or $SOURCE_KAFKA_CLUSTER_ID)",
    )
    parser.add_argument(
        "--principal",
        action="append",
        dest="principals",
        default=None,
        help="repeatable; omit to discover principals automatically",
    )
    parser.add_argument(
        "--role",
        action="append",
        dest="roles",
        default=None,
        help="repeatable; discover principals holding these roles instead of ROLE_TO_ACL_OPS",
    )
    parser.add_argument(
        "--all-roles",
        action="store_true",
        help="discover principals across all predefined Confluent RBAC roles (audit unmapped roles too)",
    )
    parser.add_argument(
        "--ca-cert",
        default=os.environ.get("MDS_CA_LOCATION"),
        help="PEM CA certificate to verify MDS's TLS (or $MDS_CA_LOCATION)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        default=os.environ.get("MDS_VERIFY_TLS", "true").lower() == "false",
        help="skip TLS verification entirely -- test environments only (or MDS_VERIFY_TLS=false)",
    )
    parser.add_argument("-o", "--output", choices=["human", "json"], default="human")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    missing = [
        flag
        for flag, val in (
            ("--mds-url / $MDS_URL", args.mds_url),
            ("--username / $MDS_USERNAME", args.username),
            ("--password / $MDS_PASSWORD", args.password),
            ("--kafka-cluster-id / $SOURCE_KAFKA_CLUSTER_ID", args.kafka_cluster_id),
        )
        if not val
    ]
    if missing:
        parser.error(f"missing required configuration: {', '.join(missing)}")

    if args.all_roles and args.roles:
        parser.error("--all-roles and --role are mutually exclusive")

    verify = False if args.insecure else (args.ca_cert if args.ca_cert else True)
    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    auth = (args.username, args.password)

    discovery_roles = CONFLUENT_PREDEFINED_ROLES if args.all_roles else args.roles

    with requests.Session() as session:
        if args.principals:
            principals = args.principals
        else:
            principals = sorted(
                _mod.discover_all_principals(
                    args.mds_url,
                    args.kafka_cluster_id,
                    auth,
                    verify,
                    roles=discovery_roles,
                    session=session,
                )
            )
            if args.output == "human":
                scope_note = "" if (args.all_roles or args.roles) else " (pass --all-roles to include unmapped roles)"
                print(f"# discovered {len(principals)} principal(s){scope_note}: {principals}", file=sys.stderr)

        role_bindings = _mod.load_role_bindings_from_mds(
            mds_url=args.mds_url,
            cluster_id=args.kafka_cluster_id,
            principals=principals,
            auth=auth,
            verify=verify,
            session=session,
        )

    if args.output == "json":
        json.dump(role_bindings, sys.stdout, indent=2)
        print()
    else:
        print_human(role_bindings)


if __name__ == "__main__":
    main()
