#!/usr/bin/env python3
"""List Kafka ACLs currently on a Conduktor Gateway.

Standalone diagnostic: the read-side counterpart to rbac_to_gateway_acl.py --
what actually landed on the Gateway after a sync.

Flags fall back to the same GATEWAY_* environment variables
rbac_to_gateway_acl.py uses, so keystore passwords don't need to be passed
on the command line.

Usage:
    GATEWAY_SSL_KEYSTORE_PASSWORD=<password> python3 list_gateway_acls.py \\
        --bootstrap-servers gateway.example.com:6969 \\
        --keystore-location /path/to/acl-admin.keystore.p12 \\
        [--ca-location /path/to/ca.crt] \\
        [--endpoint-identification https|none] \\
        [--principal User:appSA] \\
        [-o json|human]

--principal filters to one principal; omit to list every ACL on the Gateway.
The identity used here must already be a Gateway superuser (or otherwise
authorized to describe ACLs), typically the same ACL-admin identity the
sync script uses.
"""
import argparse
import json
import os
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
        print(
            f"{b.principal:<70} {b.restype.name:<8} {b.resource_pattern_type.name:<10} "
            f"{b.name:<40} {b.operation.name:<10} {b.permission_type.name}"
        )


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


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--bootstrap-servers",
        default=os.environ.get("GATEWAY_BOOTSTRAP_SERVERS"),
        help="Gateway bootstrap servers (or $GATEWAY_BOOTSTRAP_SERVERS)",
    )
    parser.add_argument(
        "--security-protocol",
        default=os.environ.get("GATEWAY_SECURITY_PROTOCOL", "SSL"),
        help="default SSL (or $GATEWAY_SECURITY_PROTOCOL)",
    )
    parser.add_argument(
        "--keystore-location",
        default=os.environ.get("GATEWAY_SSL_KEYSTORE_LOCATION"),
        help="PKCS12 keystore path (or $GATEWAY_SSL_KEYSTORE_LOCATION)",
    )
    parser.add_argument(
        "--keystore-password",
        default=os.environ.get("GATEWAY_SSL_KEYSTORE_PASSWORD"),
        help="PKCS12 keystore password (or $GATEWAY_SSL_KEYSTORE_PASSWORD)",
    )
    parser.add_argument(
        "--ca-location",
        default=os.environ.get("GATEWAY_SSL_CA_LOCATION"),
        help="PEM CA certificate used to verify the Gateway (or $GATEWAY_SSL_CA_LOCATION)",
    )
    parser.add_argument(
        "--endpoint-identification",
        choices=["https", "none"],
        default=os.environ.get("GATEWAY_SSL_ENDPOINT_IDENTIFICATION", "https").lower(),
        help="TLS hostname verification: 'https' (default) or 'none' (or $GATEWAY_SSL_ENDPOINT_IDENTIFICATION)",
    )
    parser.add_argument("--principal", default=None, help="omit to list every ACL")
    parser.add_argument("-o", "--output", choices=["human", "json"], default="human")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.bootstrap_servers:
        parser.error("missing required configuration: --bootstrap-servers / $GATEWAY_BOOTSTRAP_SERVERS")

    security_protocol = args.security_protocol.upper()
    conf = {
        "bootstrap.servers": args.bootstrap_servers,
        "security.protocol": security_protocol,
    }
    if "SSL" in security_protocol:
        conf["ssl.endpoint.identification.algorithm"] = args.endpoint_identification
        if args.ca_location:
            conf["ssl.ca.location"] = args.ca_location
        if security_protocol == "SSL" and (not args.keystore_location or args.keystore_password is None):
            parser.error(
                "--keystore-location / $GATEWAY_SSL_KEYSTORE_LOCATION and "
                "--keystore-password / $GATEWAY_SSL_KEYSTORE_PASSWORD are required when security-protocol=SSL"
            )
        if bool(args.keystore_location) != (args.keystore_password is not None):
            parser.error("--keystore-location and --keystore-password must be provided together")
        if args.keystore_location:
            conf["ssl.keystore.location"] = args.keystore_location
            conf["ssl.keystore.password"] = args.keystore_password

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
