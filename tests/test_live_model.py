import copy
import json
from pathlib import Path

import pytest

from infragraph_slicer.live_model import SnapshotError, parse_snapshot

FIXTURE = Path(__file__).parent / "drift_fixtures" / "iam.json"


def raw() -> dict:
    return json.loads(FIXTURE.read_text())


def test_good_snapshot_parses_once_into_typed_models():
    snap = parse_snapshot(raw())
    assert snap.account == "111122223333"
    role = snap.roles[0]
    assert (role.kind, role.name, role.path) == ("role", "app", "/")
    assert role.trust is not None and role.trust.parsed and role.trust.statements[0].effect == "Allow"
    assert [d.name for d in role.inline] == ["inline-s3"]
    assert {a.arn for a in role.attached} == {
        "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
        "arn:aws:iam::111122223333:policy/custom",
    }
    assert snap.users[0].boundary == "arn:aws:iam::111122223333:policy/boundary"
    assert snap.users[0].groups == ("devs",)


def test_url_encoded_documents_are_decoded():
    snap = parse_snapshot(raw())
    doc = snap.groups[0].inline[0]
    assert doc.parsed and doc.statements[0].actions == ["s3:GetObject"]


def test_customer_policy_uses_the_default_version():
    snap = parse_snapshot(raw())
    custom = next(p for p in snap.policies if p.name == "custom")
    assert custom.document is not None and custom.document.statements[0].actions == ["sns:Publish"]


def test_aws_managed_policies_keep_their_default_document():
    snap = parse_snapshot(raw())
    assert snap.account == "111122223333"
    managed = next(p for p in snap.policies if p.arn == "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess")
    assert managed.document is not None and managed.document.parsed
    assert managed.document.statements[0].actions == ["s3:Get*", "s3:List*"]


def test_no_default_version_leaves_the_document_unresolved():
    data = raw()
    for version in data["Policies"][0]["PolicyVersionList"]:
        version["IsDefaultVersion"] = False
    custom = next(p for p in parse_snapshot(data).policies if p.name == "custom")
    assert custom.document is None


def test_two_default_versions_are_unresolved_not_first_wins():
    data = raw()
    for version in data["Policies"][0]["PolicyVersionList"]:
        version["IsDefaultVersion"] = True
    custom = next(p for p in parse_snapshot(data).policies if p.name == "custom")
    assert custom.document is None


def test_unparseable_document_is_marked_not_dropped():
    data = raw()
    data["RoleDetailList"][0]["RolePolicyList"][0]["PolicyDocument"] = "%7Bnot json"
    doc = parse_snapshot(data).roles[0].inline[0]
    assert doc.parsed is False and doc.statements == ()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("RoleDetailList") and d.pop("UserDetailList") and d.pop("GroupDetailList") and d.pop("Policies"),
        lambda d: d.update(RoleDetailList="oops"),
        lambda d: d["RoleDetailList"].append("notadict"),
        lambda d: d["RoleDetailList"][0].pop("RoleName"),
        lambda d: d["RoleDetailList"][0].update(Arn="arn:aws:iam::12345:role/app"),
        lambda d: d["UserDetailList"][0].update(Arn="arn:aws:iam::999999999999:user/alice"),
        lambda d: d["RoleDetailList"][0].update(RolePolicyList="x"),
        lambda d: d["RoleDetailList"][0]["AttachedManagedPolicies"].append({"PolicyName": "n"}),
    ],
)
def test_bad_shapes_raise_snapshot_error(mutate):
    data = copy.deepcopy(raw())
    mutate(data)
    with pytest.raises(SnapshotError):
        parse_snapshot(data)


def test_not_an_object_raises():
    for value in ([], "x", None, 3):
        with pytest.raises(SnapshotError):
            parse_snapshot(value)  # type: ignore[arg-type]


def test_empty_snapshot_needs_an_explicit_account():
    empty = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    with pytest.raises(SnapshotError):
        parse_snapshot(empty)
    assert parse_snapshot(empty, account="123456789012").account == "123456789012"


def test_explicit_account_must_match_the_snapshot():
    with pytest.raises(SnapshotError):
        parse_snapshot(raw(), account="123456789012")
    assert parse_snapshot(raw(), account="111122223333").account == "111122223333"
