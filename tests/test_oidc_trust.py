"""OIDC and SAML trust (D-3): provider URLs are not secrets, Federated principals are typed sources, a GitHub
OIDC role is a CI source for ACC002, and a missing or wildcard sub is flagged."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from infragraph_slicer import access, sensitivity, store
from infragraph_slicer.access import GapQuestion as Q
from infragraph_slicer.cli import main
from infragraph_slicer.exposure import _Graph, evaluate  # pyright: ignore[reportPrivateUsage]
from infragraph_slicer.tf_extractor import sync_root

PROVIDER = 'arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com'
EKS = 'oidc.eks.us-east-1.amazonaws.com/id/ABCDEF'
HEAD = 'provider "aws" {\n  region = "us-east-1"\n  allowed_account_ids = ["111111111111"]\n}\n'


def _gh_trust(cond: str = '"token.actions.githubusercontent.com:sub"="repo:acme/app:ref:refs/heads/main"') -> str:
    c = f", Condition={{StringLike={{{cond}}}}}" if cond else ""
    return ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="' + PROVIDER
            + '"}, Action="sts:AssumeRoleWithWebIdentity"' + c + '}]})')


def _role(label: str, trust: str, policy: str = "") -> str:
    out = f'resource "aws_iam_role" "{label}" {{\n  name = "{label}"\n  assume_role_policy = {trust}\n}}\n'
    if policy:
        out += (f'resource "aws_iam_role_policy" "{label}" {{\n  role = aws_iam_role.{label}.id\n'
                f'  policy = jsonencode({{Version="2012-10-17", Statement=[{{Effect="Allow", {policy}}}]}})\n}}\n')
    return out


S3_READ = 'Action="s3:GetObject", Resource="arn:aws:s3:::x/*"'


def _sync(tmp_path: Path, tf: str) -> Path:
    root = tmp_path / "tf"
    root.mkdir(exist_ok=True)
    (root / "main.tf").write_text(HEAD + tf)
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def _findings(db: Path) -> list[Any]:
    conn = store.connect(db)
    try:
        return evaluate(conn).findings
    finally:
        conn.close()


def _rules(db: Path, anchor: str) -> set[str]:
    return {f.rule_id for f in _findings(db) if f.anchor == anchor}


def _gaps(db: Path) -> list[Any]:
    conn = store.connect(db)
    try:
        return access.gap_records(_Graph(conn))
    finally:
        conn.close()


# ---- the sensitivity closure ----

def test_github_oidc_role_with_sub_and_s3_read_has_no_exp004_005_006_and_no_trust_gap(tmp_path):
    db = _sync(tmp_path, _role("ci", _gh_trust(), S3_READ))
    assert not _rules(db, "aws_iam_role.ci") & {"EXP004", "EXP005", "EXP006", "EXP008"}
    assert not [g for g in _gaps(db) if g.question is Q.TRUST_UNRESOLVED]


def test_show_prints_the_trust_policy_with_the_sub(tmp_path, capsys):
    db = _sync(tmp_path, _role("ci", _gh_trust(), S3_READ))
    assert main(["show", "--db", str(db), "aws_iam_role.ci"]) == 0
    out = capsys.readouterr().out
    assert "repo:acme/app:ref:refs/heads/main" in out and "<redacted>" not in out


def test_oidc_provider_resource_and_policy_document_form_are_not_redacted(tmp_path):
    tf = '''
resource "aws_iam_openid_connect_provider" "gh" {
  url = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type = "Federated"
      identifiers = [aws_iam_openid_connect_provider.gh.arn]
    }
    condition {
      test = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values = ["repo:acme/app:*"]
    }
  }
}
resource "aws_iam_role" "ci" {
  name = "ci"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}
'''
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        nodes = {n.id: n for n in _Graph(conn).nodes}
        assert sensitivity.REDACTED not in json.dumps(nodes["aws_iam_openid_connect_provider.gh"].attrs, default=str)
        trusts = access.federated_trusts(_Graph(conn))
    finally:
        conn.close()
    [t] = trusts
    assert (t.kind, t.provider, t.sub_state, t.subs) == ("github_oidc", "token.actions.githubusercontent.com", "scoped", ("repo:acme/app:*",))
    assert not [g for g in _gaps(db) if g.question is Q.TRUST_UNRESOLVED]


def test_a_real_token_named_attribute_is_still_redacted(tmp_path):
    tf = ('variable "github_token" {\n  default = "ghp_abc123"\n}\n'
          'resource "aws_ssm_parameter" "p" {\n  name = "p"\n  github_token = "ghp_abc123"\n  value = var.github_token\n}\n')
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        node = next(n for n in _Graph(conn).nodes if n.id == "aws_ssm_parameter.p")
        dumped = json.dumps(node.attrs, default=str)
    finally:
        conn.close()
    assert "ghp_abc123" not in dumped and sensitivity.REDACTED in dumped


def test_only_the_oidc_condition_key_is_exempt_not_other_token_keys():
    assert not sensitivity.key_is_secret("token.actions.githubusercontent.com:sub", "repo:acme/app:*")
    assert not sensitivity.key_is_secret(f"{EKS}:sub", "system:serviceaccount:default:app")
    assert sensitivity.key_is_secret("github_token", "ghp_x")
    assert sensitivity.key_is_secret("token.example.com:sub", "x")
    assert sensitivity.key_is_secret("token.actions.githubusercontent.com:secret_token", "x")
    scrubbed = sensitivity.scrub_plain({"token.actions.githubusercontent.com:sub": "repo:acme/app:*", "github_token": "ghp_x"})
    assert scrubbed == {"token.actions.githubusercontent.com:sub": "repo:acme/app:*", "github_token": sensitivity.REDACTED}


# ---- typed trust sources and EXP008 ----

def test_missing_sub_is_flagged_and_names_the_provider(tmp_path):
    db = _sync(tmp_path, _role("ci", _gh_trust(cond=""), S3_READ))
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.anchor == "aws_iam_role.ci" and f.confidence == "confirmed"
    assert "token.actions.githubusercontent.com" in json.dumps(f.to_dict())


def test_wildcard_sub_is_flagged_for_repo_star_and_bare_star(tmp_path):
    for sub in ("repo:*", "*", "repo:*:ref:refs/heads/main"):
        db = _sync(tmp_path, _role("ci", _gh_trust(f'"token.actions.githubusercontent.com:sub"="{sub}"'), "Action=\"iam:*\", Resource=\"*\""))
        assert "EXP008" in _rules(db, "aws_iam_role.ci"), sub


def test_org_scoped_or_exact_sub_is_not_flagged(tmp_path):
    for sub in ("repo:acme/*", "repo:acme/app:ref:refs/heads/main", "repo:acme/app:*"):
        db = _sync(tmp_path, _role("ci", _gh_trust(f'"token.actions.githubusercontent.com:sub"="{sub}"')))
        assert "EXP008" not in _rules(db, "aws_iam_role.ci"), sub


def test_aud_only_condition_is_not_a_sub(tmp_path):
    db = _sync(tmp_path, _role("ci", _gh_trust('"token.actions.githubusercontent.com:aud"="sts.amazonaws.com"')))
    assert "EXP008" in _rules(db, "aws_iam_role.ci")


def test_unresolved_sub_is_flagged_possible_and_not_scoped(tmp_path):
    tf = 'variable "repo" {}\n' + _role("ci", _gh_trust('"token.actions.githubusercontent.com:sub"=var.repo'))
    db = _sync(tmp_path, tf)
    conn = store.connect(db)
    try:
        [t] = access.federated_trusts(_Graph(conn))
    finally:
        conn.close()
    assert t.sub_state == "unresolved"
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.confidence == "possible" and f.anchor == "aws_iam_role.ci"


def test_sub_built_from_unset_var_is_flagged_possible(tmp_path):
    tf = 'variable "org" {}\n' + _role("ci", _gh_trust('"token.actions.githubusercontent.com:sub"="repo:${var.org}/*"'), S3_READ)
    [f] = [f for f in _findings(_sync(tmp_path, tf)) if f.rule_id == "EXP008"]
    assert f.confidence == "possible"


def test_null_operator_on_sub_does_not_pin_the_subject(tmp_path):
    trust = ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="' + PROVIDER
             + '"}, Action="sts:AssumeRoleWithWebIdentity", Condition={Null={"token.actions.githubusercontent.com:sub"="false"}}}]})')
    db = _sync(tmp_path, _role("ci2", trust, S3_READ))
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.anchor == "aws_iam_role.ci2" and f.confidence == "confirmed"


def test_prefix_wildcard_in_the_org_segment_is_a_wildcard_sub(tmp_path):
    for sub in ("repo:acme*", "repo:ac?e/app"):
        db = _sync(tmp_path, _role("ci3", _gh_trust(f'"token.actions.githubusercontent.com:sub"="{sub}"'), S3_READ))
        assert "EXP008" in _rules(db, "aws_iam_role.ci3"), sub


def test_irsa_without_sub_is_flagged_naming_the_cluster_provider(tmp_path):
    trust = ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="arn:aws:iam::111111111111:oidc-provider/'
             + EKS + '"}, Action="sts:AssumeRoleWithWebIdentity"}]})')
    db = _sync(tmp_path, _role("irsa", trust))
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert EKS in json.dumps(f.to_dict())


def _irsa(sub: str = "system:serviceaccount:default:app") -> str:
    return ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="arn:aws:iam::111111111111:oidc-provider/'
            + EKS + '"}, Action="sts:AssumeRoleWithWebIdentity", Condition={StringEquals={"' + EKS + ':sub"="' + sub + '"}}}]})')


def test_irsa_role_is_a_typed_source_with_a_service_account_gap_and_a_kubectl_read(tmp_path):
    db = _sync(tmp_path, _role("irsa", _irsa()))
    conn = store.connect(db)
    try:
        [t] = access.federated_trusts(_Graph(conn))
    finally:
        conn.close()
    assert (t.kind, t.provider, t.sub_state) == ("eks_irsa", EKS, "scoped")
    [g] = [g for g in _gaps(db) if g.question is Q.SERVICE_ACCOUNT_UNRESOLVED]
    assert g.resource == "aws_iam_role.irsa" and g.settle_cmd is not None and g.settle_cmd[:2] == ("kubectl", "get") and "service account" in g.evidence_needed
    assert "EXP008" not in _rules(db, "aws_iam_role.irsa")


def test_irsa_gap_shows_in_the_coverage_json(tmp_path, capsys):
    db = _sync(tmp_path, _role("irsa", _irsa()))
    assert main(["coverage", "--db", str(db), "--format", "json"]) == 0
    causes = {c["cause"] for c in json.loads(capsys.readouterr().out)["access_gaps"]["by_cause"]}
    assert "access_service_account_unresolved" in causes


def test_wildcard_irsa_sub_is_flagged(tmp_path):
    db = _sync(tmp_path, _role("irsa", _irsa("system:serviceaccount:*:*")))
    assert "EXP008" in _rules(db, "aws_iam_role.irsa")


def test_saml_trust_is_a_typed_source_with_no_gap_and_no_finding(tmp_path):
    trust = ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="arn:aws:iam::111111111111:saml-provider/okta"},'
             ' Action="sts:AssumeRoleWithSAML", Condition={StringEquals={"SAML:aud"="https://signin.aws.amazon.com/saml"}}}]})')
    db = _sync(tmp_path, _role("saml", trust))
    conn = store.connect(db)
    try:
        [t] = access.federated_trusts(_Graph(conn))
    finally:
        conn.close()
    assert (t.kind, t.provider) == ("saml", "okta")
    assert "EXP008" not in _rules(db, "aws_iam_role.saml")
    assert not [g for g in _gaps(db) if g.question in (Q.SERVICE_ACCOUNT_UNRESOLVED, Q.TRUST_UNRESOLVED)]


# ---- ACC002 from the CI source ----

ADMIN = _role("admin", 'jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={AWS="arn:aws:iam::111111111111:root"}, Action="sts:AssumeRole"}]})',
              'Action="iam:*", Resource="*"')
CI_ASSUMES = ('resource "aws_iam_role_policy" "ci_assume" {\n  role = aws_iam_role.ci.id\n'
              '  policy = jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Action="sts:AssumeRole", Resource="arn:aws:iam::111111111111:role/admin"}]})\n}\n')


def _acc002(db: Path, anchor: str) -> list[Any]:
    return [f for f in _findings(db) if f.rule_id == "ACC002" and f.anchor == anchor]


def test_github_ci_role_that_can_assume_an_admin_role_is_an_acc002_source_labelled_with_its_sub(tmp_path):
    db = _sync(tmp_path, _role("ci", _gh_trust(), S3_READ) + CI_ASSUMES + ADMIN)
    found = _acc002(db, "aws_iam_role.ci")
    assert found and all(f.access["source"] == "ci" for f in found)
    admin = [f for f in found if f.access["target"] == "aws_iam_role.admin"]
    assert admin and "repo:acme/app:ref:refs/heads/main" in json.dumps(admin[0].to_dict())
    assert admin[0].access["ci"]["sub"] == "repo:acme/app:ref:refs/heads/main"


def test_ci_source_with_wildcard_sub_is_still_a_source_and_says_so(tmp_path):
    db = _sync(tmp_path, _role("ci", _gh_trust('"token.actions.githubusercontent.com:sub"="repo:*"'), S3_READ) + CI_ASSUMES + ADMIN)
    found = [f for f in _acc002(db, "aws_iam_role.ci") if f.access["target"] == "aws_iam_role.admin"]
    assert found and found[0].access["ci"]["sub_state"] == "wildcard"


def test_eks_and_saml_roles_are_not_ci_sources(tmp_path):
    saml = ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated="arn:aws:iam::111111111111:saml-provider/okta"},'
            ' Action="sts:AssumeRoleWithSAML"}]})')
    for label, trust in (("ci", _irsa()), ("ci", saml)):
        db = _sync(tmp_path, _role(label, trust, S3_READ) + CI_ASSUMES + ADMIN)
        assert not _acc002(db, "aws_iam_role.ci")


def test_read_only_ci_role_reaches_nothing(tmp_path):
    db = _sync(tmp_path, _role("ci", _gh_trust(), S3_READ) + ADMIN)
    assert not _acc002(db, "aws_iam_role.ci")


def test_coverage_has_a_meaning_for_every_access_gap_question(tmp_path, capsys):
    from infragraph_slicer.coverage import CAUSES

    assert {f"access_{q.value}" for q in Q} <= set(CAUSES)
    tf = 'variable "r" {}\nresource "aws_lambda_function" "f" {\n  function_name = "f"\n  role = var.r\n}\n'
    db = _sync(tmp_path, tf)
    assert main(["coverage", "--db", str(db), "--format", "json"]) == 0
    causes = {c["cause"] for c in json.loads(capsys.readouterr().out)["access_gaps"]["by_cause"]}
    assert "access_workload_role_unresolved" in causes


def test_host_exemption_needs_a_boundary_so_prefixed_keys_stay_secret(tmp_path):
    for key in ("ci-token.actions.githubusercontent.com:sub", "auth-token.actions.githubusercontent.com:sub",
                "my_token.actions.githubusercontent.com:sub", "token.actions.githubusercontent.com.evil:sub"):
        assert sensitivity.key_is_secret(key, "x"), key
    assert not sensitivity.key_is_secret("token.actions.githubusercontent.com:sub", "x")


def test_prefixed_oidc_looking_key_is_redacted_end_to_end(tmp_path, capsys):
    tf = 'locals {\n  cfg = {\n    "ci-token.actions.githubusercontent.com:sub" = "Zq9xRealSecretValue77"\n  }\n}\n'
    db = _sync(tmp_path, tf)
    assert main(["show", "--db", str(db), "local.cfg"]) == 0
    assert "Zq9xRealSecretValue77" not in capsys.readouterr().out
    assert b"Zq9xRealSecretValue77" not in db.read_bytes()


# ---- fail-open gaps in federated trust parsing (scanner items 55, 56) ----

GH_SUB = '"token.actions.githubusercontent.com:sub"="repo:acme/app:ref:refs/heads/main"'


def _fed_trust(action: str = '"sts:AssumeRoleWithWebIdentity"', op: str = "StringLike", cond: str = GH_SUB,
               principal: str = '"' + PROVIDER + '"') -> str:
    c = f', Condition={{"{op}"={{{cond}}}}}' if cond else ""
    return ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated=' + principal
            + '}, Action=' + action + c + '}]})')


def _trusts(db: Path) -> list[access.FederatedTrust]:
    conn = store.connect(db)
    try:
        return access.federated_trusts(_Graph(conn))
    finally:
        conn.close()


def test_wildcard_trust_action_still_parses_the_federated_principal(tmp_path):
    for action in ("sts:AssumeRoleWith*", "sts:Assume*", "sts:*Web*", "STS:assumerolewith?ebIdentity"):
        db = _sync(tmp_path, _role("ci", _fed_trust(f'"{action}"', cond=""), S3_READ))
        [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
        assert f.anchor == "aws_iam_role.ci" and f.confidence == "confirmed", action


def test_saml_wildcard_trust_action_is_still_a_typed_source(tmp_path):
    db = _sync(tmp_path, _role("saml", _fed_trust('"sts:AssumeRoleWithS*"', cond="",
                                                     principal='"arn:aws:iam::111111111111:saml-provider/okta"')))
    [t] = _trusts(db)
    assert (t.kind, t.provider) == ("saml", "okta")


def test_unrelated_trust_action_is_not_federated(tmp_path):
    db = _sync(tmp_path, _role("ci", _fed_trust('"sts:TagSession"', cond="")))
    assert not _trusts(db)


def test_unresolved_trust_action_reads_as_possibly_federated(tmp_path):
    tf = 'variable "act" {}\n' + _role("ci", _fed_trust("var.act", cond=""), S3_READ)
    db = _sync(tmp_path, tf)
    [t] = _trusts(db)
    assert t.possible and t.sub_state == "missing"
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.confidence == "possible"


def test_if_exists_sub_does_not_pin_the_subject(tmp_path):
    for op in ("StringLikeIfExists", "StringEqualsIfExists", "ForAllValues:StringLike"):
        db = _sync(tmp_path, _role("ci", _fed_trust(op=op), S3_READ))
        [t] = _trusts(db)
        assert t.sub_state == "missing", op
        [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
        assert f.confidence == "confirmed", op


def test_sub_keyed_to_another_provider_does_not_pin_the_github_subject(tmp_path):
    db = _sync(tmp_path, _role("ci", _fed_trust(op="StringEquals", cond=f'"{EKS}:sub"="system:serviceaccount:default:app"'), S3_READ))
    [t] = _trusts(db)
    assert t.kind == "github_oidc" and t.sub_state == "missing" and t.subs == ()
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.confidence == "confirmed"


def test_sub_state_is_per_principal_when_one_statement_names_two_providers(tmp_path):
    principal = '["' + PROVIDER + '", "arn:aws:iam::111111111111:oidc-provider/' + EKS + '"]'
    db = _sync(tmp_path, _role("ci", _fed_trust(op="StringEquals", principal=principal), S3_READ))
    by_kind = {t.kind: t for t in _trusts(db)}
    assert by_kind["github_oidc"].sub_state == "scoped"
    assert by_kind["eks_irsa"].sub_state == "missing" and by_kind["eks_irsa"].subs == ()
    assert "EXP008" in _rules(db, "aws_iam_role.ci")


def test_unresolved_provider_with_a_sub_is_unresolved_never_scoped(tmp_path):
    tf = 'variable "prov" {}\n' + _role("ci", _fed_trust(op="StringEquals", principal="var.prov"), S3_READ)
    db = _sync(tmp_path, tf)
    [t] = _trusts(db)
    assert t.possible and t.sub_state == "unresolved"
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.confidence == "possible"


def test_correctly_scoped_github_role_stays_clean(tmp_path):
    for op in ("StringEquals", "StringLike", "ForAnyValue:StringLike"):
        for host in ("token.actions.githubusercontent.com", "Token.Actions.GithubUserContent.com"):
            cond = f'"{host}:sub"="repo:acme/app:ref:refs/heads/main"'
            db = _sync(tmp_path, _role("ci", _fed_trust(op=op, cond=cond), S3_READ))
            [t] = _trusts(db)
            assert t.sub_state == "scoped", (op, host)
            assert not _rules(db, "aws_iam_role.ci") & {"EXP004", "EXP005", "EXP006", "EXP008"}, (op, host)


def test_sub_key_with_an_unresolved_host_is_unresolved_not_missing(tmp_path):
    tf = 'variable "host" {}\n' + _role("ci", _fed_trust(op="StringEquals", cond='"${var.host}:sub"="repo:acme/app:ref:refs/heads/main"'), S3_READ)
    db = _sync(tmp_path, tf)
    [t] = _trusts(db)
    assert t.sub_state == "unresolved"
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.confidence == "possible"


def _effect_trust(effect: str) -> str:
    return ('jsonencode({Version="2012-10-17", Statement=[{Effect=' + effect + ', Principal={Federated="' + PROVIDER
            + '"}, Action="sts:AssumeRoleWithWebIdentity"}]})')


def test_unresolved_effect_keeps_the_federated_trust_as_possible(tmp_path):
    tf = 'variable "eff" {}\n' + _role("ci", _effect_trust("var.eff"), S3_READ) + CI_ASSUMES + ADMIN
    db = _sync(tmp_path, tf)
    [t] = _trusts(db)
    assert t.kind == "github_oidc" and t.possible and t.sub_state == "missing"
    [f] = [f for f in _findings(db) if f.rule_id == "EXP008"]
    assert f.anchor == "aws_iam_role.ci" and f.confidence == "possible"
    admin = [f for f in _acc002(db, "aws_iam_role.ci") if f.access["target"] == "aws_iam_role.admin"]
    assert admin and all(f.confidence == "possible" for f in admin)


def test_resolved_deny_is_not_a_federated_trust(tmp_path):
    db = _sync(tmp_path, _role("ci", _effect_trust('"Deny"'), S3_READ) + CI_ASSUMES + ADMIN)
    assert not _trusts(db)
    assert "EXP008" not in _rules(db, "aws_iam_role.ci") and not _acc002(db, "aws_iam_role.ci")


# ---- IRSA trust whose provider arrives through a var / module output (plan v8 item 6) ----

_OIDC_PROV = ('resource "aws_iam_openid_connect_provider" "{n}" {{\n  url = "https://oidc.eks.us-east-1.amazonaws.com/id/{i}"\n'
              '  client_id_list = ["sts.amazonaws.com"]\n  thumbprint_list = ["0000000000000000000000000000000000000000"]\n}}\n')


def _irsa_via_module(tmp_path: Path, passed: str, providers: str) -> Path:
    root = tmp_path / "tf"
    (root / "mods" / "iam").mkdir(parents=True)
    (root / "main.tf").write_text(HEAD + providers + f'module "iam" {{\n  source = "./mods/iam"\n  oidc_provider_arn = {passed}\n}}\n')
    trust = ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated=var.oidc_provider_arn},'
             ' Action="sts:AssumeRoleWithWebIdentity", Condition={StringEquals={"oidc.eks.us-east-1.amazonaws.com/id/AAA:sub"="system:serviceaccount:app:app"}}}]})')
    (root / "mods" / "iam" / "main.tf").write_text('variable "oidc_provider_arn" {}\n' + _role("irsa", trust))
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def test_irsa_provider_through_a_module_variable_reads_scoped_not_unresolved(tmp_path):
    db = _irsa_via_module(tmp_path, "aws_iam_openid_connect_provider.a.arn", _OIDC_PROV.format(n="a", i="AAA"))
    [t] = _trusts(db)
    assert (t.kind, t.provider, t.sub_state, t.possible) == ("eks_irsa", "oidc.eks.us-east-1.amazonaws.com/id/AAA", "scoped", False)
    assert not [f for f in _findings(db) if f.rule_id == "EXP008"]


def test_irsa_provider_with_two_candidate_targets_stays_unresolved(tmp_path):
    provs = _OIDC_PROV.format(n="a", i="AAA") + _OIDC_PROV.format(n="b", i="BBB")
    db = _irsa_via_module(tmp_path, "var.flag ? aws_iam_openid_connect_provider.a.arn : aws_iam_openid_connect_provider.b.arn", provs)
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible


def test_irsa_provider_with_no_resolvable_target_stays_unresolved(tmp_path):
    db = _irsa_via_module(tmp_path, "var.somewhere_else", _OIDC_PROV.format(n="a", i="AAA"))
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible


def test_irsa_provider_ref_to_a_non_provider_resource_stays_unresolved(tmp_path):
    other = 'resource "aws_iam_role" "other" {\n  name = "other"\n  assume_role_policy = "{}"\n}\n'
    db = _irsa_via_module(tmp_path, "aws_iam_role.other.arn", other)
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible


# ---- review: a conditional provider ref is not one certain provider ----

def test_irsa_provider_ternary_with_one_provider_branch_stays_unresolved(tmp_path):
    db = _irsa_via_module(tmp_path, "var.flag ? aws_iam_openid_connect_provider.a.arn : var.existing_arn", _OIDC_PROV.format(n="a", i="AAA"))
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible
    assert "EXP008" in {f.rule_id for f in _findings(db)}


def test_irsa_provider_ternary_written_in_the_principal_stays_unresolved(tmp_path):
    prin = "var.flag ? aws_iam_openid_connect_provider.a.arn : var.existing_arn"
    tf = 'variable "flag" {}\nvariable "existing_arn" {}\n' + _OIDC_PROV.format(n="a", i="AAA") + _role(
        "irsa", _fed_trust(op="StringEquals", principal=prin, cond='"oidc.eks.us-east-1.amazonaws.com/id/AAA:sub"="system:serviceaccount:app:app"'), S3_READ)
    db = _sync(tmp_path, tf)
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible
    assert "EXP008" in _rules(db, "aws_iam_role.irsa")


# ---- a var with a literal default is not one certain provider ----

def _irsa_var_default(tmp_path: Path, module_arg: str) -> Path:
    root = tmp_path / "tf"
    (root / "mods" / "iam").mkdir(parents=True)
    (root / "main.tf").write_text(HEAD + _OIDC_PROV.format(n="a", i="AAA") + f'module "iam" {{\n  source = "./mods/iam"\n{module_arg}}}\n')
    trust = ('jsonencode({Version="2012-10-17", Statement=[{Effect="Allow", Principal={Federated=var.oidc_provider_arn},'
             ' Action="sts:AssumeRoleWithWebIdentity", Condition={StringEquals={"oidc.eks.us-east-1.amazonaws.com/id/AAA:sub"="system:serviceaccount:app:app"}}}]})')
    (root / "mods" / "iam" / "main.tf").write_text(
        'variable "oidc_provider_arn" {\n  default = "arn:aws:iam::111122223333:oidc-provider/other"\n}\n' + _role("irsa", trust))
    db = tmp_path / "g.db"
    sync_root(root, db)
    return db


def test_irsa_var_literal_default_not_passed_stays_unresolved(tmp_path):
    db = _irsa_var_default(tmp_path, "")
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible
    assert "EXP008" in {f.rule_id for f in _findings(db)}


def test_irsa_var_literal_default_overridden_by_ref_follows_the_override(tmp_path):
    db = _irsa_var_default(tmp_path, "  oidc_provider_arn = aws_iam_openid_connect_provider.a.arn\n")
    [t] = _trusts(db)
    assert (t.provider, t.sub_state, t.possible) == ("oidc.eks.us-east-1.amazonaws.com/id/AAA", "scoped", False)


def test_irsa_var_literal_default_overridden_by_conditional_stays_unresolved(tmp_path):
    db = _irsa_var_default(tmp_path, "  oidc_provider_arn = var.c ? aws_iam_openid_connect_provider.a.arn : \"arn:aws:iam::111122223333:oidc-provider/other\"\n")
    [t] = _trusts(db)
    assert t.sub_state == "unresolved" and t.possible
