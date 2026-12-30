#!/bin/bash
# Example: sync role bindings from a live MDS to Conduktor Gateway ACLs.
# Copy and fill in the values for your deployment. Dry run is enabled by
# default -- review the plan, then re-run with ACL_SYNC_DRY_RUN=false.
#
# The Gateway identity must be a Gateway superuser dedicated to ACL
# administration, never an identity applications authenticate as.
set -euo pipefail
cd "$( dirname "${BASH_SOURCE[0]}" )/.."

export RBAC_SOURCE="mds"
export MDS_URL="https://mds.example.com:8091"
export MDS_USERNAME="<read-only-mds-user>"
export MDS_PASSWORD="<password>"
export MDS_CA_LOCATION="/path/to/mds-ca.crt"
export SOURCE_KAFKA_CLUSTER_ID="<confluent-kafka-cluster-id>"
# export RBAC_PRINCIPALS="User:appA,User:appB"   # optional: narrow the sync

# Or sync from a file instead of MDS:
# export RBAC_SOURCE="file"
# export ROLE_BINDINGS_FILE="examples/role-bindings.example.yaml"

export GATEWAY_BOOTSTRAP_SERVERS="gateway.example.com:6969"
export GATEWAY_SECURITY_PROTOCOL="SSL"
export GATEWAY_SSL_KEYSTORE_LOCATION="/path/to/acl-admin.keystore.p12"
export GATEWAY_SSL_KEYSTORE_PASSWORD="<password>"
export GATEWAY_SSL_CA_LOCATION="/path/to/gateway-ca.crt"
# export GATEWAY_SSL_ENDPOINT_IDENTIFICATION="none"   # test environments only

export ACL_SYNC_DRY_RUN="${ACL_SYNC_DRY_RUN:-true}"
export ACL_SYNC_PRUNE="${ACL_SYNC_PRUNE:-false}"

python3 rbac_to_gateway_acl.py "$@"
