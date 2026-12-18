"""The selector matcher: NONE only when proven disjoint, CERTAIN only when proven, everything else POSSIBLE."""
from __future__ import annotations

import pytest

from infragraph_slicer import arnmatch as m
from infragraph_slicer.arnmatch import Level

ROLE = m.identity_target("role", "123456789012", "svc/", "deploy", "aws_iam_role.deploy", "aws", False)


def lv(text: str, target: m.Target | list[m.Target] = ROLE) -> Level:
    return m.match(m.selector(text), target).level


@pytest.mark.parametrize("text,expected", [
    ("arn:aws:iam::123456789012:role/svc/deploy", Level.CERTAIN),
    ("arn:aws:iam::123456789012:role/svc/*", Level.CERTAIN),
    ("arn:aws:iam::123456789012:role/svc/dep?oy", Level.CERTAIN),
    ("arn:aws:iam::*:role/*", Level.CERTAIN),
    ("arn:*:*:*:*:*", Level.CERTAIN),
    ("arn*", Level.CERTAIN),
    ("*", Level.CERTAIN),
    ("arn:aws:iam::123456789012:role/svc/deplo", Level.NONE),
    ("arn:aws:iam::123456789012:role/deploy", Level.NONE),  # the path is part of the ARN
    ("arn:aws:iam::999999999999:role/svc/deploy", Level.NONE),
    ("arn:aws:iam::123456789012:user/svc/deploy", Level.NONE),
    ("arn:aws:iam::123456789012:role/svc/dep[l]oy", Level.NONE),  # no character classes
    ("arn:aws:iam::123456789012:role/svc/DEPLOY", Level.NONE),  # the resource part is case-sensitive
    ("ARN:AWS:IAM::123456789012:role/svc/deploy", Level.CERTAIN),  # partition and service are not
    ("arn:aws:s3:::deploy", Level.NONE),
    ("arn:aws-us-gov:iam::123456789012:role/svc/deploy", Level.NONE),  # partition proven
])
def test_known_target(text, expected):
    assert lv(text) is expected


def test_interpolation_is_possible_when_it_can_match_and_none_when_it_cannot():
    assert lv("arn:aws:iam::123456789012:role/svc/${var.n}") is Level.POSSIBLE
    assert lv("arn:aws:iam::${var.a}:role/svc/deploy") is Level.POSSIBLE
    assert lv("arn:aws:iam::123456789012:role/svc/${var.n}-x") is Level.NONE
    assert lv("arn:aws:iam::999999999999:role/${var.n}") is Level.NONE


def test_unknown_facts_are_possible_never_none():
    unknown = m.identity_target("role", None, None, "deploy", "x", "aws", False)
    assert lv("arn:aws:iam::123456789012:role/svc/deploy", unknown) is Level.POSSIBLE
    assert lv("arn:aws:iam::123456789012:role/*", unknown) is Level.POSSIBLE  # account unknown
    assert lv("arn:aws:iam::*:role/*", unknown) is Level.CERTAIN
    assert lv("arn:aws:iam::123456789012:role/svc/other", unknown) is Level.NONE  # the name is known and differs
    nameless = m.identity_target("role", "123456789012", None, None, "x", "aws", False)
    assert lv("arn:aws:iam::123456789012:role/anything", nameless) is Level.POSSIBLE
    assert lv("arn:aws:iam::123456789012:user/anything", nameless) is Level.NONE
    assert lv("arn:aws:iam::123456789012:role/?", nameless) is Level.POSSIBLE  # the name may be longer than one character


def test_assumed_partition_is_possible_not_none_for_another_partition():
    assumed = m.identity_target("role", "123456789012", "", "r", "x", "aws", True)
    assert lv("arn:aws-us-gov:iam::123456789012:role/r", assumed) is Level.POSSIBLE
    assert lv("arn:aws:iam::123456789012:role/r", assumed) is Level.CERTAIN
    assert lv("arn:aws:iam::123456789012:role/other", assumed) is Level.NONE
    unknown = m.identity_target("role", "123456789012", "", "r", "x", None, False)
    assert lv("arn:aws-cn:iam::123456789012:role/r", unknown) is Level.POSSIBLE


def test_a_reference_is_certain_only_for_its_own_node():
    assert m.match(m.ref_selector("aws_iam_role.deploy"), ROLE).level is Level.CERTAIN
    assert m.match(m.ref_selector("aws_iam_role.other"), ROLE).level is Level.NONE


def test_secret_suffix_and_name_only_form():
    secrets = m.secret_targets("prod/db", "123456789012", None, "s")
    assert lv("arn:aws:secretsmanager:*:*:secret:prod/db-??????", secrets) is Level.CERTAIN
    assert lv("arn:aws:secretsmanager:*:*:secret:prod/*", secrets) is Level.CERTAIN
    assert lv("arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db", secrets) is Level.POSSIBLE  # region unknown, name only
    assert lv("arn:aws:secretsmanager:*:*:secret:prod/db", secrets) is Level.POSSIBLE  # name-only form is never certain
    assert lv("arn:aws:secretsmanager:*:*:secret:staging/*", secrets) is Level.NONE
    assert lv("arn:aws:secretsmanager:*:*:*", secrets) is Level.CERTAIN
    assert lv("arn:aws:secretsmanager:*:*:secret:prod/db-:?????", secrets) is Level.NONE  # the suffix is not a colon


def test_ssm_leading_slash_rule():
    assert lv("arn:aws:ssm:*:*:parameter/db/pw", m.ssm_target("/db/pw", "1", "r", "p")) is Level.CERTAIN
    assert lv("arn:aws:ssm:*:*:parameter/db/pw", m.ssm_target("db/pw", "1", "r", "p")) is Level.CERTAIN
    assert lv("arn:aws:ssm:*:*:parameter//db/pw", m.ssm_target("/db/pw", "1", "r", "p")) is Level.NONE


def test_kms_key_arn_with_unknown_key_id_is_possible_not_none():
    key = m.kms_key_target("123456789012", "us-east-1", "k")
    assert lv("arn:aws:kms:us-east-1:123456789012:key/1234abcd", key) is Level.POSSIBLE
    assert lv("arn:aws:kms:*:*:key/*", key) is Level.CERTAIN
    assert lv("arn:aws:kms:us-west-2:123456789012:key/1234abcd", key) is Level.NONE
    assert m.match(m.ref_selector("k"), key).level is Level.CERTAIN


def test_bucket_and_objects():
    b = m.bucket_targets("data", "b")
    assert lv("arn:aws:s3:::data", b) is Level.CERTAIN
    assert lv("arn:aws:s3:::data/*", b) is Level.CERTAIN  # names every object of the bucket
    assert lv("arn:aws:s3:::other/*", b) is Level.NONE
    assert lv("*", b) is Level.CERTAIN


def test_a_hole_never_swallows_a_colon():
    assert lv("arn:aws:iam::123456789012:role/svc/deploy:x") is Level.NONE
    secrets = m.secret_targets("n", None, None, "s")
    assert lv("arn:aws:secretsmanager:a:b:secret:n-abcdef", secrets) is Level.POSSIBLE  # region a, account b
    assert lv("arn:aws:secretsmanager:a:b:c:secret:n-abcdef", secrets) is Level.NONE  # one field, not two


@pytest.mark.parametrize("pattern,text,fold,expected", [
    ("s3:Get*", "s3:GetObject", False, True), ("s3:get*", "s3:GetObject", True, True), ("s3:get*", "s3:GetObject", False, False),
    ("s3:[GP]etObject", "s3:GetObject", False, False), ("s3:?etObject", "s3:GetObject", False, True), ("*", "", False, True),
])
def test_wild_match(pattern, text, fold, expected):
    assert m.wild_match(pattern, text, fold) is expected


@pytest.mark.parametrize("wide,narrow,expected", [
    ("*", "anything*", True), ("s3:*", "s3:Get*", True), ("s3:*", "s3:GetObject", True), ("s3:Get*", "s3:*", False),
    ("s3:G*t", "s3:Get*", False), ("a*", "?a", False), ("arn:aws:s3:::b*", "arn:aws:s3:::b/x/*", True),
    ("a${x}", "a", False), ("s3:Get?", "s3:Get*", False), ("a?*", "a?x", True), ("s3:GetObject", "s3:GetObject", True),
])
def test_contains_proves_only_what_it_can(wide, narrow, expected):
    assert m.contains(wide, narrow) is expected


def test_parse_arn_splits_at_most_five_times():
    p = m.parse_arn("arn:aws:iam::123456789012:role/a:b:c")
    assert p is not None and p.resource == "role/a:b:c" and p.account == "123456789012"
    assert m.parse_arn("arn:aws:iam") is None and m.parse_arn("x:aws:iam::1:r") is None
