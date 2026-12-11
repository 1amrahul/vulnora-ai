"""OpenAPI (JSON or YAML) import -> Endpoint rows. No requests are sent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from app.services import ServiceError, record_endpoint

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
_PATH_PARAM = re.compile(r"\{[^/{}]+\}")


@dataclass
class OpenApiImportResult:
    paths: int = 0
    operations: int = 0
    endpoints_created: int = 0
    errors: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "paths": self.paths,
            "operations": self.operations,
            "endpoints_created": self.endpoints_created,
            "errors": self.errors or [],
        }


def _load_spec(text: str) -> dict[str, Any]:
    text = (text or "").strip()
    if not text:
        raise ServiceError("empty OpenAPI document")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if data is None:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ServiceError("OpenAPI YAML needs PyYAML (pip install pyyaml)") from exc
        try:
            data = yaml.safe_load(text)
        except Exception as exc:  # noqa: BLE001
            raise ServiceError("OpenAPI document is not valid JSON or YAML") from exc
    if not isinstance(data, dict):
        raise ServiceError("OpenAPI document must be a JSON or YAML object")
    return data


def _resolve_refs(node: Any, components: dict[str, Any], depth: int = 0) -> Any:
    if depth > 8:
        return node
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/"):
            target: Any = components
            for part in ref[len("#/components/") :].split("/"):
                if isinstance(target, dict) and part in target:
                    target = target[part]
                else:
                    return node
            return _resolve_refs(target, components, depth + 1)
        return {k: _resolve_refs(v, components, depth + 1) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve_refs(item, components, depth + 1) for item in node]
    return node


def _param_names(operation: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for param in operation.get("parameters") or []:
        if isinstance(param, dict) and param.get("name"):
            names.append(str(param["name"]))
    return names


def import_openapi(session, project_id: int, text: str) -> OpenApiImportResult:
    spec = _load_spec(text)
    paths = spec.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ServiceError("OpenAPI document has no paths")

    result = OpenApiImportResult(errors=[])
    components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
    servers = spec.get("servers") or []
    base_url = ""
    if servers and isinstance(servers[0], dict):
        base_url = str(servers[0].get("url") or "")

    for path, item in paths.items():
        result.paths += 1
        if not isinstance(item, dict):
            result.errors.append(f"{path}: path item is not an object")
            continue
        shared_params = item.get("parameters") or []
        for method in _HTTP_METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            result.operations += 1
            merged = dict(operation)
            params = list(shared_params) + list(operation.get("parameters") or [])
            merged["parameters"] = params
            resolved = _resolve_refs(merged, components)
            names = _param_names(resolved if isinstance(resolved, dict) else {})
            full_url = ""
            if base_url:
                full_url = (base_url.rstrip("/") + "/" + str(path).lstrip("/"))[:2000]
            record_endpoint(
                session,
                project_id,
                method=method.upper(),
                path=str(path)[:1000],
                full_url=full_url,
                source="openapi",
                parameters=[{"name": n, "category": "openapi"} for n in names],
                confidence=0.9,
            )
            result.endpoints_created += 1

    return result
