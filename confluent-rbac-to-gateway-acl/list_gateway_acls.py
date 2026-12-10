#!/usr/bin/env python3
"""List Kafka ACLs currently on a Conduktor Gateway.

Standalone diagnostic: the read-side counterpart to rbac_to_gateway_acl.py --
what actually landed on the Gateway after a sync.

Usage:
    python3 list_gateway_acls.py \\
        --bootstrap-servers localhost:6969 \\
        --keystore-location /path/to/acl-admin.keystore.p12 \\
        --keystore-password changeit \\
        [--ca-location /path/to/ca.crt] \\
        [--principal User:appSA] \\
        [-o json|human]

--principal filters to one principal; omit to list every ACL on the Gateway.
The identity used here must already be a Gateway superuser (or otherwise
authorized to describe ACLs), typically the same ACL-admin identity the
sync script uses.
"""
import argparse
import json
import sys

from confluent_kafka.admin import (
    AclBindingFilter,
    AclOperation,
    AclPermissionType,
    AdminClient,
    ResourcePatternType,
    ResourceType,
)


def print_human(bindings):
    if not bindings:
        print("(no ACLs)")
        return
    for b in sorted(bindings, key=str):
        print(f"{b.principal:<70} {b.restype.name:<8} {b.resource_pattern_type.name:<10} "
              f"{b.name:<40} {b.operation.name:<10} {b.permission_type.name}")


def to_dict(b):
    return {
        "principal": b.principal,
        "resourceType": b.restype.name,
        "patternType": b.resource_pattern_type.name,
        "name": b.name,
        "operation": b.operation.name,
        "permissionType": b.permission_type.name,
        "host": b.host,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bootstrap-servers", required=True)
    parser.add_argument("--security-protocol", default="SSL")
    parser.add_argument("--keystore-location", required=True)
    parser.add_argument("--keystore-password", required=True)
    parser.add_argument("--ca-location", help="PEM CA certificate used to verify the Gateway")
    parser.add_argument("--principal", default=None, help="omit to list every ACL")
    parser.add_argument("-o", "--output", choices=["human", "json"], default="human")
    args = parser.parse_args()

    conf = {
        "bootstrap.servers": args.bootstrap_servers,
        "security.protocol": args.security_protocol,
        "ssl.keystore.location": args.keystore_location,
        "ssl.keystore.password": args.keystore_password,
        # This is the ACL-admin control channel, not a customer client path --
        # see the matching comment in rbac_to_gateway_acl.py.
        "ssl.endpoint.identification.algorithm": "none",
    }
    if args.ca_location:
        conf["ssl.ca.location"] = args.ca_location

    admin = AdminClient(conf)
    f = AclBindingFilter(
        ResourceType.ANY,
        None,
        ResourcePatternType.ANY,
        args.principal,
        None,
        AclOperation.ANY,
        AclPermissionType.ANY,
    )
    bindings = list(admin.describe_acls(f).result())

    if args.output == "json":
        json.dump([to_dict(b) for b in bindings], sys.stdout, indent=2)
        print()
    else:
        print_human(bindings)


if __name__ == "__main__":
    main()
