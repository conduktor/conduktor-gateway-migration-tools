import json
import sys
from pathlib import Path
from unittest import mock

import pytest
from confluent_kafka.admin import (
    AclBinding,
    AclOperation,
    AclPermissionType,
    ResourcePatternType,
    ResourceType,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import list_gateway_acls  # noqa: E402
import list_role_bindings  # noqa: E402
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


def test_developer_read_on_prefixed_topic_and_group():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL,
        {
            "DeveloperRead": [
                binding("Topic", "orders.", "PREFIXED"),
                binding("Group", "orders-cg.", "PREFIXED"),
            ]
        },
        CLUSTER,
    )
    assert ops(acls) == {
        (ResourceType.TOPIC, "orders.", ResourcePatternType.PREFIXED, AclOperation.READ),
        (ResourceType.TOPIC, "orders.", ResourcePatternType.PREFIXED, AclOperation.DESCRIBE),
        (ResourceType.GROUP, "orders-cg.", ResourcePatternType.PREFIXED, AclOperation.READ),
        (ResourceType.GROUP, "orders-cg.", ResourcePatternType.PREFIXED, AclOperation.DESCRIBE),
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


def test_resource_owner_maps_transactional_id_and_never_grants_lifecycle_or_config_ops():
    acls = sync.desired_acls_for_principal(
        PRINCIPAL,
        {
            "ResourceOwner": [
                binding("Topic", "t"),
                binding("Group", "g"),
                binding("TransactionalId", "tx-1"),
            ]
        },
        CLUSTER,
    )
    assert (ResourceType.TRANSACTIONAL_ID, "tx-1", ResourcePatternType.LITERAL, AclOperation.WRITE) in ops(acls)
    assert (ResourceType.TRANSACTIONAL_ID, "tx-1", ResourcePatternType.LITERAL, AclOperation.DESCRIBE) in ops(acls)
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


def test_unmapped_role_and_resource_type_are_skipped_and_logged(caplog):
    roles = {
        "SystemAdmin": [binding("Topic", "t")],
        "DeveloperRead": [binding("Subject", "orders-value")],
    }
    with caplog.at_level("WARNING", logger="rbac-to-gateway-acl"):
        assert sync.desired_acls_for_principal(PRINCIPAL, roles, CLUSTER) == set()
    assert "role SystemAdmin has no ACL mapping defined" in caplog.text
    assert "unmapped resourceType Subject, skipping" in caplog.text


def test_empty_or_invalid_yaml_file(tmp_path):
    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("# comment only\n")
    assert sync.load_role_bindings_from_file(empty_file) == {}

    bad_file = tmp_path / "list.yaml"
    bad_file.write_text("- item1\n")
    with pytest.raises(ValueError, match="expected top-level YAML mapping"):
        sync.load_role_bindings_from_file(bad_file)

    assert sync.desired_acls_for_principal(PRINCIPAL, None, CLUSTER) == set()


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


def test_mds_response_is_normalized_and_strips_trailing_slash():
    patterns = [{"resourceType": "Topic", "name": "t", "patternType": "LITERAL"}]
    scope = {"clusters": {"kafka-cluster": CLUSTER}}
    payload = {"scope": scope, "rolebindings": {PRINCIPAL: {"DeveloperRead": patterns}}}
    with mock.patch.object(sync.requests, "post", return_value=_response(payload)) as post:
        result = sync.load_role_bindings_from_mds("https://mds.example.com:8091/", CLUSTER, [PRINCIPAL], None, True)
    assert result == {PRINCIPAL: {"DeveloperRead": [{"resourcePatterns": patterns, "scope": scope}]}}
    assert (
        post.call_args.args[0]
        == "https://mds.example.com:8091/security/1.0/lookup/rolebindings/principal/User%3Aapp"
    )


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
        assert sync.discover_all_principals("https://mds/", CLUSTER, None, True) == {"User:a", "User:b"}


def test_build_admin_conf_tls_defaults_and_protocols():
    ssl_conf = sync.build_admin_conf(
        {
            "GATEWAY_BOOTSTRAP_SERVERS": "gateway.example.com:6969",
            "GATEWAY_SSL_KEYSTORE_LOCATION": "/path/admin.p12",
            "GATEWAY_SSL_KEYSTORE_PASSWORD": "<password>",
            "GATEWAY_SSL_CA_LOCATION": "/path/ca.crt",
        }
    )
    assert ssl_conf["ssl.endpoint.identification.algorithm"] == "https"
    assert ssl_conf["ssl.ca.location"] == "/path/ca.crt"

    plaintext_conf = sync.build_admin_conf(
        {
            "GATEWAY_BOOTSTRAP_SERVERS": "localhost:6969",
            "GATEWAY_SECURITY_PROTOCOL": "PLAINTEXT",
        }
    )
    assert plaintext_conf == {"bootstrap.servers": "localhost:6969", "security.protocol": "PLAINTEXT"}

    with pytest.raises(ValueError, match="GATEWAY_SSL_KEYSTORE_LOCATION"):
        sync.build_admin_conf({"GATEWAY_BOOTSTRAP_SERVERS": "gateway.example.com:6969"})

    with pytest.raises(ValueError, match="GATEWAY_SSL_ENDPOINT_IDENTIFICATION"):
        sync.build_admin_conf(
            {
                "GATEWAY_BOOTSTRAP_SERVERS": "gateway.example.com:6969",
                "GATEWAY_SSL_KEYSTORE_LOCATION": "/path/admin.p12",
                "GATEWAY_SSL_KEYSTORE_PASSWORD": "<password>",
                "GATEWAY_SSL_ENDPOINT_IDENTIFICATION": "bogus",
            }
        )


def _done_future(value=None, exc=None):
    fut = mock.Mock()
    if exc is not None:
        fut.result.side_effect = exc
    else:
        fut.result.return_value = value
    return fut


def test_run_offline_dry_run_does_not_call_gateway():
    env = {
        "RBAC_SOURCE": "file",
        "ROLE_BINDINGS_FILE": str(EXAMPLE),
        "SOURCE_KAFKA_CLUSTER_ID": "my-kafka-cluster-id",
    }
    with mock.patch.object(sync, "AdminClient") as admin_cls:
        assert sync.run(env) == 0
        admin_cls.assert_not_called()


def test_run_defaults_to_dry_run_even_when_gateway_is_configured():
    env = {
        "RBAC_SOURCE": "file",
        "ROLE_BINDINGS_FILE": str(EXAMPLE),
        "SOURCE_KAFKA_CLUSTER_ID": "my-kafka-cluster-id",
        "GATEWAY_BOOTSTRAP_SERVERS": "gateway.example.com:6969",
        "GATEWAY_SECURITY_PROTOCOL": "PLAINTEXT",
    }
    fake_admin = mock.Mock()
    fake_admin.describe_acls.return_value = _done_future([])
    with mock.patch.object(sync, "AdminClient", return_value=fake_admin):
        assert sync.run(env) == 0
    fake_admin.describe_acls.assert_called_once()
    fake_admin.create_acls.assert_not_called()
    fake_admin.delete_acls.assert_not_called()


def test_run_creates_missing_prunes_extra_and_logs_untracked(tmp_path, caplog):
    yaml_file = tmp_path / "bindings.yaml"
    yaml_file.write_text(
        '"User:payments-app":\n'
        "  DeveloperRead:\n"
        "    - resourcePatterns:\n"
        '        - name: "orders"\n'
        "          patternType: LITERAL\n"
        "          resourceType: Topic\n"
        "      scope:\n"
        "        clusters:\n"
        "          kafka-cluster: my-kafka-cluster-id\n"
    )
    stale = AclBinding(
        ResourceType.TOPIC,
        "legacy",
        ResourcePatternType.LITERAL,
        "User:payments-app",
        "*",
        AclOperation.READ,
        AclPermissionType.ALLOW,
    )
    untracked = AclBinding(
        ResourceType.TOPIC,
        "admin-topic",
        ResourcePatternType.LITERAL,
        "User:former-app",
        "*",
        AclOperation.READ,
        AclPermissionType.ALLOW,
    )
    fake_admin = mock.Mock()
    fake_admin.describe_acls.return_value = _done_future([stale, untracked])
    fake_admin.create_acls.side_effect = lambda bindings: {b: _done_future() for b in bindings}
    fake_admin.delete_acls.side_effect = lambda filters: {f: _done_future() for f in filters}

    env = {
        "RBAC_SOURCE": "file",
        "ROLE_BINDINGS_FILE": str(yaml_file),
        "SOURCE_KAFKA_CLUSTER_ID": "my-kafka-cluster-id",
        "GATEWAY_BOOTSTRAP_SERVERS": "gateway.example.com:6969",
        "GATEWAY_SECURITY_PROTOCOL": "PLAINTEXT",
        "ACL_SYNC_DRY_RUN": "false",
        "ACL_SYNC_PRUNE": "true",
    }
    with caplog.at_level("INFO", logger="rbac-to-gateway-acl"):
        with mock.patch.object(sync, "AdminClient", return_value=fake_admin):
            assert sync.run(env) == 0

    created = fake_admin.create_acls.call_args.args[0]
    assert {b.operation for b in created} == {AclOperation.READ, AclOperation.DESCRIBE}
    deleted = fake_admin.delete_acls.call_args.args[0]
    assert len(deleted) == 1
    assert deleted[0].name == "legacy"
    assert "User:former-app" in caplog.text


def test_helper_clis_accept_env_vars_and_all_roles(monkeypatch, capsys):
    monkeypatch.setenv("MDS_URL", "https://mds.example.com:8091")
    monkeypatch.setenv("MDS_USERNAME", "reader")
    monkeypatch.setenv("MDS_PASSWORD", "<password>")
    monkeypatch.setenv("SOURCE_KAFKA_CLUSTER_ID", CLUSTER)

    fake_session = mock.MagicMock()
    fake_session.__enter__.return_value = fake_session

    def fake_post(url, **_):
        if "/lookup/role/" in url:
            role = url.rsplit("/", 1)[1]
            return _response(["User:mgr"] if role == "DeveloperManage" else [])
        return _response(
            {
                "scope": {"clusters": {"kafka-cluster": CLUSTER}},
                "rolebindings": {
                    "User:mgr": {
                        "DeveloperManage": [{"resourceType": "Topic", "name": "t", "patternType": "LITERAL"}]
                    }
                },
            }
        )

    fake_session.post.side_effect = fake_post
    with mock.patch.object(list_role_bindings.requests, "Session", return_value=fake_session):
        list_role_bindings.main(["--all-roles", "-o", "json"])

    out = json.loads(capsys.readouterr().out)
    assert "User:mgr" in out

    monkeypatch.setenv("GATEWAY_BOOTSTRAP_SERVERS", "gateway.example.com:6969")
    monkeypatch.setenv("GATEWAY_SECURITY_PROTOCOL", "PLAINTEXT")
    fake_admin = mock.Mock()
    fake_admin.describe_acls.return_value = _done_future([])
    with mock.patch.object(list_gateway_acls, "AdminClient", return_value=fake_admin):
        list_gateway_acls.main(["-o", "json"])
    assert json.loads(capsys.readouterr().out) == []
