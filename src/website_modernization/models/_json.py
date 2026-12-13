"""Strict, bounded JSON decoding for untrusted local and registry inputs."""

import json
from math import isfinite


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _constant(_: str) -> object:
    raise ValueError("Nonfinite JSON value.")


def strict_json(raw: bytes, *, max_nodes: int, max_string: int) -> dict[str, object]:
    source = raw.decode("utf-8")
    # Reject deep nesting before the recursive decoder runs.
    depth = 0
    quoted = escaped = False
    for char in source:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > 32:
                raise ValueError("JSON nesting limit exceeded.")
        elif char in "]}":
            depth -= 1

    value: object = json.loads(source, object_pairs_hook=_pairs, parse_constant=_constant)
    if not isinstance(value, dict):
        raise ValueError("JSON object required.")
    pending: list[object] = [value]
    count = 0
    while pending:
        item = pending.pop()
        count += 1
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str):
            if len(item) > max_string:
                raise ValueError("JSON string limit exceeded.")
            item.encode("utf-8")
        elif isinstance(item, float) and not isfinite(item):
            raise ValueError("Nonfinite JSON value.")
        if count + len(pending) > max_nodes:
            raise ValueError("JSON node limit exceeded.")
    return value
