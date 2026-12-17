from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from infragraph_slicer.cli import main
from infragraph_slicer.wa import context as ctxmod
from infragraph_slicer.wa import lens as lensmod
from infragraph_slicer.wa.lens import FetchError, WAError

FIX = Path(__file__).parent / "wa_fixtures"
LENS_RAW = (FIX / "lens.json").read_text()
PAGE = (FIX / "page.md").read_text()
FIX_OVERLAY = {"SEC": json.loads((FIX / "overlay_SEC.json").read_text())}
LENS_URL = lensmod.LENS_URL


class FakeNet:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str]]] = []
        self.fail = False
        self.etag = '"v1"'

    def __call__(self, url: str, headers: dict[str, str]):
        self.calls.append((url, dict(headers)))
        if self.fail:
            raise FetchError("boom timeout")
        if headers.get("If-None-Match") == self.etag:
            return 304, {}, b""
        body = LENS_RAW if url == LENS_URL else PAGE
        return 200, {"etag": self.etag, "last-modified": "Mon"}, body.encode()


@pytest.fixture
def net(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    n = FakeNet()
    monkeypatch.setattr(lensmod, "http_get", n)
    return n


@pytest.fixture
def overlay_dir(tmp_path):
    d = tmp_path / "ov"
    d.mkdir()
    (d / "SEC.json").write_text((FIX / "overlay_SEC.json").read_text())
    return d


# ---------- overlay packaging / schema ----------

def _validate(inst, schema, root, path="$"):
    errs = []
    if "$ref" in schema:
        return _validate(inst, root["$defs"][schema["$ref"].split("/")[-1]], root, path)
    if "enum" in schema and inst not in schema["enum"]:
        errs.append(f"{path}: {inst!r} not in enum")
    t = schema.get("type")
    types = {"object": dict, "array": list, "string": str, "null": type(None)}
    ts = t if isinstance(t, list) else [t] if t else []
    if ts and not any(isinstance(inst, types[x]) for x in ts):
        return [f"{path}: expected {t}"]
    if "pattern" in schema and not re.search(schema["pattern"], inst):
        errs.append(f"{path}: {inst!r} !~ {schema['pattern']}")
    if isinstance(inst, dict):
        for r in schema.get("required", []):
            if r not in inst:
                errs.append(f"{path}: missing {r}")
        props = schema.get("properties", {})
        ap = schema.get("additionalProperties", True)
        for k, v in inst.items():
            if "propertyNames" in schema:
                errs += _validate(k, schema["propertyNames"], root, f"{path}.<key {k}>")
            if k in props:
                errs += _validate(v, props[k], root, f"{path}.{k}")
            elif ap is False:
                errs.append(f"{path}: unexpected {k}")
            elif isinstance(ap, dict):
                errs += _validate(v, ap, root, f"{path}.{k}")
    if isinstance(inst, list) and "items" in schema:
        for i, v in enumerate(inst):
            errs += _validate(v, schema["items"], root, f"{path}[{i}]")
    return errs


def _strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v)


def test_overlay_files_match_schema():
    schema = json.loads((Path(ctxmod.__file__).parent / "schema.json").read_text())
    files = sorted(ctxmod.overlay_root().glob("*.json"))
    assert len(files) == 6
    for f in files:
        data = json.loads(f.read_text())
        assert _validate(data, schema, schema) == [], f.name
        assert all(k.startswith(data["pillar"]) for k in data["best_practices"])


def test_schema_validator_catches_bad_overlay():
    schema = json.loads((Path(ctxmod.__file__).parent / "schema.json").read_text())
    bad = {"pillar": "SEC", "lens_version_seen": "x",
           "best_practices": {"SEC01-BP01": {"assessability": "maybe", "checks": []}}}
    assert _validate(bad, schema, schema)


def test_overlay_holds_no_aws_titles():
    lens = lensmod.parse_lens(LENS_RAW)
    titles = {bp.title for bp in lens.bps()} | {q.title for q in lens.questions}
    fixture_overlay = FIX_OVERLAY["SEC"]
    leaked = [s for s in _strings(fixture_overlay) if s in titles]
    assert leaked == []
    # the real overlay must not contain the fixture's (or any parsed) title verbatim either
    for e in ctxmod.load_overlay().values():
        assert not [s for s in _strings(e) if s in titles]


def test_real_overlay_never_has_title_fields():
    for e in ctxmod.load_overlay().values():
        assert not ({"title", "url", "risk", "risk_rules", "description"} & set(e))


# ---------- lens parsing ----------

def test_parse_lens_ids_and_skip_none_choice():
    lens = lensmod.parse_lens(LENS_RAW)
    assert [b.id for b in lens.bps()] == ["SEC08-BP01", "SEC08-BP02", "REL01-BP01"]
    assert lens.questions[0].pillar == "SEC"
    assert lens.questions[0].risk_rules[0]["risk"] == "NO_RISK"


def test_parse_lens_invalid():
    with pytest.raises(WAError):
        lensmod.parse_lens('{"nope": 1}')
    with pytest.raises(WAError):
        lensmod.parse_lens("not json")


def test_extract_risk_and_doc_url():
    assert lensmod.extract_risk(PAGE) == "High"
    assert lensmod.extract_risk("nothing") is None
    bp = lensmod.parse_lens(LENS_RAW).bps()[1]
    assert (lensmod.doc_url(bp) or "").endswith("/sec08-bp02.md")


# ---------- cache ----------

def test_cache_hit_revalidate_offline(net):
    t0 = 1_000_000.0
    r = lensmod.load_lens(now=t0)
    assert len(net.calls) == 1 and not r.stale
    lensmod.load_lens(now=t0 + 3600)  # within TTL: no network
    assert len(net.calls) == 1
    r = lensmod.load_lens(now=t0 + 8 * 86400)  # expired: conditional GET -> 304
    assert len(net.calls) == 2
    assert net.calls[1][1]["If-None-Match"] == '"v1"'
    assert net.calls[1][1]["If-Modified-Since"] == "Mon"
    assert r.fetched_at == t0 + 8 * 86400
    lensmod.load_lens(now=t0 + 8 * 86400 + 1)  # 304 refreshed the TTL clock
    assert len(net.calls) == 2


def test_refresh_forces_revalidation(net):
    lensmod.load_lens(now=1000.0)
    lensmod.load_lens(now=1001.0, refresh=True)
    assert len(net.calls) == 2


def test_network_failure_falls_back_to_stale_cache(net):
    lensmod.load_lens(now=1_000_000.0)
    net.fail = True
    r = lensmod.load_lens(now=1_000_000.0 + 30 * 86400)
    assert r.stale and r.note.startswith("stale, fetched 1970-01-12")


def test_offline_uses_cache_and_flags_stale(net):
    lensmod.load_lens(now=time.time())
    n = len(net.calls)
    r = lensmod.load_lens(offline=True)
    assert not r.stale and len(net.calls) == n
    r = lensmod.load_lens(offline=True, now=time.time() + 30 * 86400)
    assert r.stale and "stale, fetched" in r.note


def test_offline_no_cache_is_clear_error(net):
    with pytest.raises(WAError, match="offline and no cache"):
        lensmod.load_lens(offline=True)
    assert net.calls == []


def test_online_failure_no_cache_errors(net):
    net.fail = True
    with pytest.raises(WAError, match="no cache"):
        lensmod.load_lens()


def test_timeout_is_mapped_to_fetcherror(monkeypatch):
    class Boom:
        def __init__(self, *a, **k): ...
        def connect(self):
            raise TimeoutError("timed out")
        def close(self): ...
    monkeypatch.setattr(lensmod.http.client, "HTTPSConnection", Boom)
    with pytest.raises(FetchError, match="timed out"):
        lensmod.http_get("https://example.com/x", {})


def test_timeouts_configured():
    assert (lensmod.CONNECT_TIMEOUT, lensmod.READ_TIMEOUT) == (5, 20)


def test_http_get_refuses_plain_http():
    with pytest.raises(FetchError):
        lensmod.http_get("http://example.com/x", {})


def test_lens_override_local_path(net):
    r = lensmod.load_lens(str(FIX / "lens.json"))
    assert r.note == "pinned local file" and net.calls == []
    with pytest.raises(WAError):
        lensmod.load_lens("http://insecure/x")


# ---------- context ----------

def _ctx(net, sel, **kw):
    res = lensmod.load_lens()
    return ctxmod.build_context(res, sel, overlay=FIX_OVERLAY["SEC"]["best_practices"], **kw)


def _ids(ctx):
    return [b["id"] for q in ctx["questions"] for b in q["bps"]]


def test_selectors(net):
    S = ctxmod.Selector
    assert _ids(_ctx(net, S(pillars=["sec"]), docs=False)) == ["SEC08-BP01", "SEC08-BP02"]
    assert _ids(_ctx(net, S(questions=["REL01"]), docs=False)) == ["REL01-BP01"]
    assert _ids(_ctx(net, S(bps=["SEC08-BP02", "REL01-BP01"]), docs=False)) == [
        "SEC08-BP02", "REL01-BP01"]
    assert _ids(_ctx(net, S(resource_types=["aws_s3_bucket"]), docs=False)) == ["SEC08-BP01"]
    assert _ids(_ctx(net, S(resource_types=["aws_kms_key"]), docs=False)) == ["SEC08-BP01"]
    assert _ids(_ctx(net, S(assessability="process"), docs=False)) == ["SEC08-BP02"]
    assert _ids(_ctx(net, S(pillars=["SEC"], assessability="static"), docs=False)) == ["SEC08-BP01"]


def test_docs_fetched_only_for_slice(net):
    _ctx(net, ctxmod.Selector(bps=["SEC08-BP02"]))
    pages = [u for u, _ in net.calls if u.endswith(".md")]
    assert pages == ["https://docs.aws.amazon.com/wellarchitected/latest/framework/sec08-bp02.md"]


def test_no_docs_skips_pages(net):
    c = _ctx(net, ctxmod.Selector(pillars=["SEC"]), docs=False)
    assert not [u for u, _ in net.calls if u.endswith(".md")]
    assert c["questions"][0]["bps"][0]["risk"] is None


def test_json_shape_and_unclassified(net):
    c = _ctx(net, ctxmod.Selector(pillars=["SEC", "REL"]))
    assert set(c) == {"provenance", "warnings", "questions"}
    assert c["provenance"]["license"] == "MIT-0"
    assert c["provenance"]["lens"] == "Fixture Lens (v1)"
    q = c["questions"][0]
    assert q["risk_rules"][1] == {"condition": "default", "risk": "HIGH_RISK"}
    b = {x["id"]: x for x in q["bps"]}
    assert b["SEC08-BP02"]["risk"] == "High"
    assert b["SEC08-BP01"]["risk"] == "High"  # fake net serves one page for every .md
    rel = c["questions"][1]["bps"][0]
    assert rel["assessability"] == "unclassified" and "checks" not in rel
    json.dumps(c)


def test_no_checks_drops_checks_and_hints(net):
    c = _ctx(net, ctxmod.Selector(bps=["SEC08-BP01"]), docs=False, checks=False)
    b = c["questions"][0]["bps"][0]
    assert "checks" not in b and "hints" not in b and b["team_questions"] == ["q1"]


def test_markdown_shape_and_truncation(net):
    c = _ctx(net, ctxmod.Selector(pillars=["SEC"]))
    md = ctxmod.render(c, "markdown")
    assert md.startswith("# AWS Well-Architected context: Fixture Lens (v1)")
    assert "license: MIT-0" in md and "overlay:" in md
    assert "## SEC08 How do you protect data at rest?" in md
    assert "**SEC08-BP02** Fixture beta practice | risk High | process" in md
    assert "check SEC08-BP01-C1 [high]: Buckets are encrypted." in md
    assert "ask: Who owns keys?" in md
    alpha = next(line for line in md.splitlines() if line.startswith("  Alpha text"))
    assert alpha.endswith("...") and len(alpha) <= ctxmod.DESC_LIMIT + 8


def test_missing_page_becomes_warning(net, monkeypatch):
    orig = net.__call__
    def flaky(url, headers):
        if url.endswith(".md"):
            raise FetchError("dead")
        return orig(url, headers)
    monkeypatch.setattr(lensmod, "http_get", flaky)
    c = _ctx(net, ctxmod.Selector(bps=["SEC08-BP02"]))
    assert c["warnings"] and "SEC08-BP02" in c["warnings"][0]
    assert c["questions"][0]["bps"][0]["risk"] is None


# ---------- drift ----------

def test_drift(net):
    lens = lensmod.parse_lens(LENS_RAW)
    ov = FIX_OVERLAY["SEC"]["best_practices"]
    hashes = {b.id: ctxmod.title_hash(b.title) for b in lens.bps()}
    hashes["SEC08-BP02"] = "000000000000"
    rep = ctxmod.compute_drift(lens, ov, hashes)
    assert rep == {"unclassified": ["REL01-BP01"], "removed": ["SEC08-BP09"],
                   "renamed": ["SEC08-BP02"]}
    assert "unclassified (1)" in ctxmod.render_drift(rep)


def test_real_overlay_and_hashes_cover_same_ids():
    assert set(ctxmod.load_overlay()) == set(ctxmod.title_hashes())


# ---------- CLI ----------

def test_cli_context_markdown(net, capsys):
    assert main(["wa", "context", "--bp", "SEC08-BP02"]) == 0
    out = capsys.readouterr().out
    assert "SEC08-BP02" in out and "risk High" in out


def test_cli_context_json_offline_no_cache(net, capsys):
    assert main(["wa", "context", "--pillar", "SEC", "--offline", "--format", "json"]) == 2
    assert "offline and no cache" in capsys.readouterr().err


def test_cli_requires_selector(net, capsys):
    assert main(["wa", "context"]) == 2


def test_cli_drift_exit_code(net, capsys):
    # real overlay vs 3-BP fixture lens: lots of removed ids -> nonzero
    assert main(["wa", "drift", "--lens", str(FIX / "lens.json")]) == 1
    assert "removed" in capsys.readouterr().out


def test_cli_no_checks_flag(net, capsys):
    assert main(["wa", "context", "--bp", "SEC08-BP01", "--no-checks", "--no-docs",
                 "--lens", str(FIX / "lens.json")]) == 0
    assert "check SEC08" not in capsys.readouterr().out
