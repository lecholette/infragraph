"""Ingest `tofu show -json` plan and state files into the graph store."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from infragraph_slicer import store
from infragraph_slicer.refs import extract_refs

REDACTED = "<redacted>"
UNKNOWN_AFTER_APPLY = "<unknown after apply>"
_INSTANCE_RE = re.compile(r"\[[^\]]*\]")
_MISSING = object()
_EXTRA_SENSITIVE_KEY_RE = re.compile(
    r"(passwd|credential|api_key|apikey|private)", re.IGNORECASE
)
_WHOLE_REDACT_KEYS = frozenset(
    {"user_data", "user_data_base64", "container_definitions"}
)


def strip_instance_keys(address: str) -> tuple[str, str]:
    keys = re.findall(r"\[([^\]]*)\]", address)
    node_id = _INSTANCE_RE.sub("", address)
    instance = ""
    if keys:
        raw = keys[-1].strip()
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            raw = raw[1:-1]
        instance = raw
    return node_id, instance


def _redact(value: Any, sensitive: Any) -> Any:
    if sensitive is True:
        return REDACTED
    if isinstance(value, dict):
        sens_map = sensitive if isinstance(sensitive, dict) else {}
        return {key: _redact(item, sens_map.get(key)) for key, item in value.items()}
    if isinstance(value, list):
        sens_list = sensitive if isinstance(sensitive, list) else []
        return [
            _redact(item, sens_list[index] if index < len(sens_list) else None)
            for index, item in enumerate(value)
        ]
    return value


def _sensitive_key(key: str) -> bool:
    from infragraph_slicer import tf_extractor

    if key in tf_extractor.NON_SECRET_KEYS:
        return False
    return bool(
        tf_extractor.SENSITIVE_KEY_RE.search(key)
        or _EXTRA_SENSITIVE_KEY_RE.search(key)
    )


def _wholesale_redact(value: Any) -> Any:
    if value == UNKNOWN_AFTER_APPLY:
        return value
    if isinstance(value, dict):
        return {str(key): _wholesale_redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_wholesale_redact(item) for item in value]
    return REDACTED


def _redact_container_definitions(value: Any) -> Any:
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            return REDACTED
        if not isinstance(parsed, (dict, list)):
            return REDACTED
        return _wholesale_redact(parsed)
    return _wholesale_redact(value)


def _redact_environment(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key == "variables":
                out[key] = _wholesale_redact(item)
            else:
                out[key] = _redact_sensitive_keys(item)
        return out
    if isinstance(value, list):
        return [_redact_environment(item) for item in value]
    return _redact_sensitive_keys(value)


def _redact_sensitive_keys(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_name = str(key)
            if key_name in _WHOLE_REDACT_KEYS:
                if key_name == "container_definitions":
                    out[key_name] = _redact_container_definitions(item)
                else:
                    out[key_name] = _wholesale_redact(item)
            elif key_name == "environment":
                out[key_name] = _redact_environment(item)
            elif isinstance(key, str) and _sensitive_key(key):
                out[key_name] = (
                    item if item == UNKNOWN_AFTER_APPLY else REDACTED
                )
            else:
                out[key_name] = _redact_sensitive_keys(item)
        return out
    if isinstance(value, list):
        return [_redact_sensitive_keys(item) for item in value]
    return value


def _apply_unknown(after: Any, unknown: Any) -> Any:
    if unknown is True:
        return UNKNOWN_AFTER_APPLY
    if isinstance(after, dict):
        return _apply_unknown_dict(after, unknown)
    if isinstance(after, list):
        return _apply_unknown_list(after, unknown)
    return after


def _apply_unknown_dict(after: dict[str, Any], unknown: Any) -> dict[str, Any]:
    out = dict(after)
    if not isinstance(unknown, dict):
        return out
    for key, marker in unknown.items():
        if key in out:
            out[key] = _apply_unknown(out[key], marker)
        elif marker not in (False, None, {}, []):
            out[key] = _apply_unknown(None, marker)
    return out


def _apply_unknown_list(after: list[Any], unknown: Any) -> list[Any]:
    out = list(after)
    if not isinstance(unknown, list):
        return out
    for index, marker in enumerate(unknown):
        if index < len(out):
            out[index] = _apply_unknown(out[index], marker)
        elif marker not in (False, None, {}, []):
            out.append(_apply_unknown(None, marker))
    return out


def _usable(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return UNKNOWN_AFTER_APPLY not in value
    if isinstance(value, list):
        return all(_usable(item) for item in value)
    if isinstance(value, dict):
        return all(_usable(item) for item in value.values())
    return True


def _choose(planned: Any, state: Any) -> tuple[Any, str]:
    if _usable(planned):
        return planned, "plan"
    if _usable(state):
        return state, "state"
    return _MISSING, ""


def _is_unresolved(value: Any) -> bool:
    if not isinstance(value, str) or "${" not in value:
        return False
    refs = extract_refs(value)
    if not refs:
        return True
    return all(ref.startswith(("var.", "local.")) for ref in refs)


def _join_sources(sources: set[str]) -> str:
    return ", ".join(sorted(sources))


def _overlay(value: Any, planned: Any, state: Any) -> tuple[Any, str]:
    if _is_unresolved(value):
        chosen, source = _choose(planned, state)
        if chosen is _MISSING:
            return value, ""
        return chosen, source
    if isinstance(value, dict):
        return _overlay_dict(value, planned, state)
    if isinstance(value, list):
        return _overlay_list(value, planned, state)
    return value, ""


def _overlay_dict(
    value: dict[str, Any], planned: Any, state: Any
) -> tuple[Any, str]:
    planned_map = planned if isinstance(planned, dict) else {}
    state_map = state if isinstance(state, dict) else {}
    out: dict[str, Any] = {}
    sources: set[str] = set()
    for key, item in value.items():
        resolved, source = _overlay(
            item, planned_map.get(key), state_map.get(key)
        )
        out[key] = resolved
        if source:
            sources.add(source)
    return out, _join_sources(sources)


def _wrapped_list_choice(
    value: list[Any], planned: Any, state: Any
) -> tuple[Any, str]:
    if len(value) != 1 or not _is_unresolved(value[0]):
        return _MISSING, ""
    if isinstance(planned, list) and len(planned) == 1:
        return _MISSING, ""
    if isinstance(planned, list) or isinstance(state, list):
        return _choose(planned, state)
    return _MISSING, ""


def _overlay_list(
    value: list[Any], planned: Any, state: Any
) -> tuple[Any, str]:
    chosen, source = _wrapped_list_choice(value, planned, state)
    if chosen is not _MISSING:
        return chosen, source
    planned_list = planned if isinstance(planned, list) else []
    state_list = state if isinstance(state, list) else []
    out: list[Any] = []
    sources: set[str] = set()
    for index, item in enumerate(value):
        resolved, item_source = _overlay(
            item,
            planned_list[index] if index < len(planned_list) else None,
            state_list[index] if index < len(state_list) else None,
        )
        out.append(resolved)
        if item_source:
            sources.add(item_source)
    return out, _join_sources(sources)


def overlay_values(
    attrs: dict[str, Any], planned: Any, state_values: Any
) -> tuple[dict[str, Any], dict[str, str]]:
    """Replace unresolved HCL references with plan/state values per top-level attr."""
    out: dict[str, Any] = {}
    sources: dict[str, str] = {}
    planned_map = planned if isinstance(planned, dict) else {}
    state_map = state_values if isinstance(state_values, dict) else {}
    for key, value in attrs.items():
        resolved, source = _overlay(
            value, planned_map.get(key), state_map.get(key)
        )
        out[key] = resolved
        if source:
            sources[key] = source
    return out, sources


def overlay_instance_values(
    attrs: dict[str, Any], instances: list[dict[str, Any]]
) -> list[tuple[str, dict[str, Any], dict[str, str]]]:
    """Overlay each plan/state instance separately against the base attrs."""
    out: list[tuple[str, dict[str, Any], dict[str, str]]] = []
    for entry in instances:
        if not isinstance(entry, dict):
            continue
        resolved, sources = overlay_values(
            attrs, entry.get("planned"), entry.get("state_values")
        )
        out.append((str(entry.get("instance", "")), resolved, sources))
    return out


def reset_ingest(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM plan_data")
    conn.execute("DELETE FROM diagnostics WHERE code = 'PLAN_UNMATCHED'")
    conn.commit()


def _node_ids(conn: sqlite3.Connection) -> set[str]:
    return {str(row["id"]) for row in store.load_nodes(conn)}


def _upsert_plan_row(
    conn: sqlite3.Connection,
    node_id: str,
    instance: str,
    address: str,
    actions: list[str],
    planned: Any,
) -> None:
    conn.execute(
        "INSERT INTO plan_data(node_id, instance, address, plan_actions_json, "
        "planned_json) VALUES(?, ?, ?, ?, ?) "
        "ON CONFLICT(node_id, instance) DO UPDATE SET address = excluded.address, "
        "plan_actions_json = excluded.plan_actions_json, "
        "planned_json = excluded.planned_json",
        (
            node_id,
            instance,
            address,
            json.dumps(actions),
            json.dumps(planned, sort_keys=True, default=str),
        ),
    )


def _upsert_state_row(
    conn: sqlite3.Connection,
    node_id: str,
    instance: str,
    address: str,
    values: Any,
) -> None:
    conn.execute(
        "INSERT INTO plan_data(node_id, instance, address, state_values_json) "
        "VALUES(?, ?, ?, ?) "
        "ON CONFLICT(node_id, instance) DO UPDATE SET address = excluded.address, "
        "state_values_json = excluded.state_values_json",
        (
            node_id,
            instance,
            address,
            json.dumps(values, sort_keys=True, default=str),
        ),
    )


def _plan_actions(change: dict[str, Any]) -> list[str]:
    raw = change.get("actions")
    if not isinstance(raw, list):
        return []
    return [str(item) for item in raw]


def ingest_plan(conn: sqlite3.Connection, plan_path: str | Path) -> int:
    """Ingest resource_changes from a plan JSON file. Returns matched count."""
    path = Path(plan_path)
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"plan file is not a JSON object: {path}")
    changes = data.get("resource_changes")
    entries = changes if isinstance(changes, list) else []
    node_ids = _node_ids(conn)
    conn.execute(
        "DELETE FROM diagnostics WHERE code = 'PLAN_UNMATCHED' AND file = ?",
        (str(path),),
    )
    matched = 0
    diagnostics: list[tuple[str, int, str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        address = str(entry.get("address", ""))
        node_id, instance = strip_instance_keys(address)
        if node_id not in node_ids:
            diagnostics.append(
                (
                    str(path),
                    0,
                    "PLAN_UNMATCHED",
                    f"unmatched plan address: {address}",
                )
            )
            continue
        change = entry.get("change")
        change_map: dict[str, Any] = change if isinstance(change, dict) else {}
        actions = _plan_actions(change_map)
        raw_planned = _apply_unknown(
            change_map.get("after"), change_map.get("after_unknown")
        )
        planned = _redact(raw_planned, change_map.get("after_sensitive"))
        planned = _redact_sensitive_keys(planned)
        _upsert_plan_row(conn, node_id, instance, address, actions, planned)
        matched += 1
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message) VALUES(?, ?, ?, ?)",
        diagnostics,
    )
    conn.commit()
    return matched


def _state_resources(
    module: dict[str, Any], prefix: str
) -> list[tuple[str, dict[str, Any]]]:
    address = str(module.get("address", prefix) or prefix)
    out: list[tuple[str, dict[str, Any]]] = []
    resources = module.get("resources")
    if isinstance(resources, list):
        for resource in resources:
            if isinstance(resource, dict):
                out.append((address, resource))
    children = module.get("child_modules")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                out.extend(_state_resources(child, address))
    return out


def _state_address(module_address: str, resource: dict[str, Any]) -> str:
    explicit = resource.get("address")
    if isinstance(explicit, str) and explicit:
        return explicit
    node_type = str(resource.get("type", ""))
    name = str(resource.get("name", ""))
    ident = f"{node_type}.{name}"
    return f"{module_address}.{ident}" if module_address else ident


def ingest_state(conn: sqlite3.Connection, state_path: str | Path) -> int:
    """Ingest state values recursively from a state JSON file."""
    path = Path(state_path)
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"state file is not a JSON object: {path}")
    values_root = data.get("values")
    root_module = (
        values_root.get("root_module")
        if isinstance(values_root, dict)
        else None
    )
    if not isinstance(root_module, dict):
        root_module = data.get("root_module")
    sources = (
        _state_resources(root_module, "") if isinstance(root_module, dict) else []
    )
    node_ids = _node_ids(conn)
    conn.execute(
        "DELETE FROM diagnostics WHERE code = 'PLAN_UNMATCHED' AND file = ?",
        (str(path),),
    )
    matched = 0
    diagnostics: list[tuple[str, int, str, str]] = []
    for module_address, resource in sources:
        address = _state_address(module_address, resource)
        node_id, instance = strip_instance_keys(address)
        if node_id not in node_ids:
            diagnostics.append(
                (
                    str(path),
                    0,
                    "PLAN_UNMATCHED",
                    f"unmatched state address: {address}",
                )
            )
            continue
        redacted = _redact(
            resource.get("values"), resource.get("sensitive_values")
        )
        redacted = _redact_sensitive_keys(redacted)
        _upsert_state_row(conn, node_id, instance, address, redacted)
        matched += 1
    conn.executemany(
        "INSERT INTO diagnostics(file, line, code, message) VALUES(?, ?, ?, ?)",
        diagnostics,
    )
    conn.commit()
    return matched


def is_replace_actions(actions: list[str]) -> bool:
    return "delete" in actions and "create" in actions
