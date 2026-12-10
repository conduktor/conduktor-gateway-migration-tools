#!/usr/bin/env python3
"""List Confluent Platform RBAC role bindings.

Standalone diagnostic: point it at MDS to see what role bindings exist,
human-readable or as JSON. Reuses load_role_bindings_from_mds() and
discover_all_principals() from rbac_to_gateway_acl.py -- same endpoints,
no second implementation to drift.

With no --principal given, every principal holding a mapped role is
discovered and listed, matching the sync script's own default full-sync
scope. Pass --principal (repeatable) to narrow it instead.

Usage:
    python3 list_role_bindings.py --mds-url https://mds:8091 \\
        --username <mds-user> --password <mds-password> \\
        --kafka-cluster-id <id> \\
        [--principal User:appSA [--principal User:otherApp]] \\
        [--ca-cert /path/to/ca.crt] [--insecure] [-o json|human]

--insecure skips TLS verification entirely. Test environments only -- same
caveat as MDS_VERIFY_TLS=false in rbac_to_gateway_acl.py (e.g. a
self-signed CA missing the X509v3 extensions Python's ssl module requires).
"""
import argparse
import json
import sys

import rbac_to_gateway_acl as _mod
import urllib3


def print_human(role_bindings):
    for principal, roles in role_bindings.items():
        print(principal)
        if not roles:
            print("  (no role bindings on this cluster)")
            continue
        for role_name, bindings in roles.items():
            for binding in bindings:
                for rp in binding["resourcePatterns"]:
                    print(f"  {role_name:<16} {rp['resourceType']:<12} {rp['patternType']:<10} {rp['name']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mds-url", required=True, help="e.g. https://mds:8091")
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--kafka-cluster-id", required=True)
    parser.add_argument("--principal", action="append", dest="principals", default=None,
                         help="repeatable; omit to discover and list every principal automatically")
    parser.add_argument("--ca-cert", help="PEM CA certificate to verify MDS's TLS")
    parser.add_argument("--insecure", action="store_true",
                         help="skip TLS verification entirely -- test environments only")
    parser.add_argument("-o", "--output", choices=["human", "json"], default="human")
    args = parser.parse_args()

    verify = False if args.insecure else (args.ca_cert if args.ca_cert else True)
    if args.insecure:
        # --insecure was explicit; suppress urllib3's per-request warning.
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    auth = (args.username, args.password)

    if args.principals:
        principals = args.principals
    else:
        principals = sorted(_mod.discover_all_principals(args.mds_url, args.kafka_cluster_id, auth, verify))
        if args.output == "human":
            print(f"# discovered {len(principals)} principal(s): {principals}", file=sys.stderr)

    role_bindings = _mod.load_role_bindings_from_mds(
        mds_url=args.mds_url,
        cluster_id=args.kafka_cluster_id,
        principals=principals,
        auth=auth,
        verify=verify,
    )

    if args.output == "json":
        json.dump(role_bindings, sys.stdout, indent=2)
        print()
    else:
        print_human(role_bindings)


if __name__ == "__main__":
    main()
