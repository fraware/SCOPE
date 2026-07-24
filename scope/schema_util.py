"""JSON Schema loading and validation helpers."""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
from referencing import Registry, Resource

_PACKAGE_DIR = Path(__file__).resolve().parent


def schemas_dir() -> Path:
    """
    Resolve the SCOPE artifact schemas directory.

    Preference order:
      1. ``SCOPE_SCHEMAS_DIR`` (explicit override / clean-wheel fixtures)
      2. Installed ``scope.schemas`` package data (wheel)
      3. Repository ``schemas/`` next to the ``scope`` package (editable checkout)
    """
    env = os.environ.get("SCOPE_SCHEMAS_DIR")
    if env:
        path = Path(env)
        if path.is_dir():
            return path
        raise FileNotFoundError(f"SCOPE_SCHEMAS_DIR is not a directory: {env}")

    candidates = (
        _PACKAGE_DIR / "schemas",  # wheel: scope/schemas via package-dir
        _PACKAGE_DIR.parent / "schemas",  # editable repo layout
    )
    for candidate in candidates:
        if candidate.is_dir() and any(candidate.glob("*.json")):
            return candidate
    raise FileNotFoundError(
        "SCOPE schemas directory not found; set SCOPE_SCHEMAS_DIR or install "
        "scope-protocol with package data"
    )


def load_schema(name: str) -> dict[str, Any]:
    path = schemas_dir() / name
    with path.open(encoding="utf-8") as fh:
        data: dict[str, Any] = json.load(fh)
        return data


@lru_cache(maxsize=1)
def _schema_registry() -> Registry:
    registry = Registry()
    root = schemas_dir()
    for path in sorted(root.glob("*.json")):
        with path.open(encoding="utf-8") as fh:
            contents = json.load(fh)
        resource = Resource.from_contents(contents)
        registry = registry.with_resource(path.name, resource)
        schema_id = contents.get("$id")
        if schema_id:
            registry = registry.with_resource(schema_id, resource)
    return registry


def validate_artifact(instance: dict[str, Any], schema_name: str) -> None:
    schema = load_schema(schema_name)
    validator = jsonschema.Draft202012Validator(schema, registry=_schema_registry())
    validator.validate(instance)
