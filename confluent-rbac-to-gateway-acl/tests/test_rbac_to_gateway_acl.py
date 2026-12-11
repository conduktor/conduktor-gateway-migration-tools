import sys
from pathlib import Path
from unittest import mock

import pytest
from confluent_kafka.admin import (
    AclOperation,
    AclPermissionType,
    ResourcePatternType,
    ResourceType,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rbac_to_gateway_acl as sync  # noqa: E402

CLUSTER = "my-cluster"
PRINCIPAL = "User:app"
EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "role-bindings.example.yaml"


def binding(resource_type, name, pattern="LITERAL", cluster=CLUSTER):
    return {
        "resourcePatterns": [{"resourceType": resource_type, "name": name, "patternType": pattern}],
        "scope": {"clusters": {"kafka-cluster": cluster}},
    }


def ops(acls):
    return {(t[0], t[1], t[2], t[5]) for t in acls}


def test_developer_read_on_prefixed_topic():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL, {"DeveloperRead": [binding("Topic", "orders.", "PREFIXED")]}, CLUSTER
    )
    assert ops(acls) == {
        (ResourceType.TOPIC, "orders.", ResourcePatternType.PREFIXED, AclOperation.READ),
        (ResourceType.TOPIC, "orders.", ResourcePatternType.PREFIXED, AclOperation.DESCRIBE),
    }
    for t in acls:
        assert t[3] == PRINCIPAL
        assert t[4] == "*"
        assert t[6] == AclPermissionType.ALLOW


def test_cluster_resource_name_is_normalized():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL, {"DeveloperWrite": [binding("Cluster", "whatever")]}, CLUSTER
    )
    assert ops(acls) == {
        (ResourceType.BROKER, "kafka-cluster", ResourcePatternType.LITERAL, AclOperation.IDEMPOTENT_WRITE),
    }


def test_resource_owner_never_grants_lifecycle_or_config_ops():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL, {"ResourceOwner": [binding("Topic", "t"), binding("Group", "g")]}, CLUSTER
    )
    forbidden = {
        AclOperation.CREATE,
        AclOperation.DELETE,
        AclOperation.ALTER,
        AclOperation.ALTER_CONFIGS,
        AclOperation.DESCRIBE_CONFIGS,
    }
    assert not {t[5] for t in acls} & forbidden


def test_bindings_on_other_clusters_are_skipped():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL, {"DeveloperRead": [binding("Topic", "t", cluster="other")]}, CLUSTER
    )
    assert acls == set()


def test_skipped_log_counts_resource_patterns(caplog):
    # Two bindings on another cluster, holding three resource patterns in total.
    two_patterns = binding("Topic", "a", cluster="other")
    two_patterns["resourcePatterns"].append({"resourceType": "Group", "name": "g", "patternType": "LITERAL"})
    roles = {"DeveloperRead": [two_patterns], "DeveloperWrite": [binding("Topic", "b", cluster="other")]}
    with caplog.at_level("INFO", logger="rbac-to-gateway-acl"):
        assert sync.desired_acls_for_principal(PRINCIPAL, roles, CLUSTER) == set()
    assert "skipped 3 resourcePattern(s)" in caplog.text


def test_no_cluster_filter_keeps_everything():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL, {"DeveloperRead": [binding("Topic", "t", cluster="other")]}, None
    )
    assert len(acls) == 2


def test_unmapped_role_and_resource_type_are_skipped():
    roles = {
        "SystemAdmin": [binding("Topic", "t")],
        "DeveloperRead": [binding("Subject", "s")],
    }
    assert sync.desired_acls_for_principal(PRINCIPAL, roles, CLUSTER) == set()


def test_example_file_maps_cleanly():
    role_bindings = sync.load_role_bindings_from_file(EXAMPLE)
    total = set()
    for principal, roles in role_bindings.items():
        total |= sync.desired_acls_for_principal(principal, roles, "my-kafka-cluster-id")
    assert total
    assert {t[3] for t in total} == set(role_bindings)


def _response(payload):
    resp = mock.Mock()
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None
    return resp


def test_mds_response_is_normalized_to_file_shape():
    patterns = [{"resourceType": "Topic", "name": "t", "patternType": "LITERAL"}]
    scope = {"clusters": {"kafka-cluster": CLUSTER}}
    payload = {"scope": scope, "rolebindings": {PRINCIPAL: {"DeveloperRead": patterns}}}
    with mock.patch.object(sync.requests, "post", return_value=_response(payload)) as post:
        result = sync.load_role_bindings_from_mds("https://mds", CLUSTER, [PRINCIPAL], None, True)
    assert result == {PRINCIPAL: {"DeveloperRead": [{"resourcePatterns": patterns, "scope": scope}]}}
    assert post.call_args.args[0] == "https://mds/security/1.0/lookup/rolebindings/principal/User%3Aapp"


def test_unexpected_mds_shape_raises():
    with mock.patch.object(sync.requests, "post", return_value=_response({"foo": 1})):
        with pytest.raises(RuntimeError, match="expected"):
            sync.load_role_bindings_from_mds("https://mds", CLUSTER, [PRINCIPAL], None, True)


def test_discover_all_principals_unions_every_mapped_role():
    by_role = {"DeveloperRead": ["User:a"], "DeveloperWrite": ["User:a", "User:b"], "ResourceOwner": []}

    def fake_post(url, **_):
        role = url.rsplit("/", 1)[1]
        return _response(by_role[role])

    with mock.patch.object(sync.requests, "post", side_effect=fake_post):
        assert sync.discover_all_principals("https://mds", CLUSTER, None, True) == {"User:a", "User:b"}
