"""Read-only installation diagnostics. Never import models, read .env or call providers.

This checks declared files and hashes, not semantic correctness or generation readiness.
It deliberately reports all missing files instead of stopping at the first missing artifact.
"""
from __future__ import annotations

import argparse
import hashlib
from importlib import metadata
import json
from pathlib import Path, PureWindowsPath
import re
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


class InstallationCheck:
    """Inspect an extracted checkout without modifying it or following outside paths."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.issues: list[dict[str, str]] = []
        self.verified: set[str] = set()
        self._hashes: dict[Path, str] = {}

    def issue(self, code: str, path: str, component: str) -> None:
        item = {"code": code, "path": path, "component": component}
        if item not in self.issues:
            self.issues.append(item)

    def path(self, relative: str, component: str) -> Path | None:
        if (not isinstance(relative, str) or not relative or PureWindowsPath(relative).drive
                or relative.startswith(("/", "\\"))):
            self.issue("unsafe_path", str(relative), component)
            return None
        candidate = (self.root / relative.replace("\\", "/")).resolve()
        if not candidate.is_relative_to(self.root):
            self.issue("unsafe_path", relative, component)
            return None
        if not candidate.is_file():
            self.issue("missing_file", relative, component)
            return None
        return candidate

    def file(self, relative: str, component: str, expected: str | None = None) -> Path | None:
        path = self.path(relative, component)
        if path is None:
            return None
        try:
            if expected is not None:
                if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                    self.issue("invalid_expected_hash", relative, component)
                    return None
                if path not in self._hashes:
                    with path.open("rb") as stream:
                        self._hashes[path] = hashlib.file_digest(stream, "sha256").hexdigest()
                if self._hashes[path] != expected:
                    self.issue("hash_mismatch", relative, component)
                    return None
            self.verified.add(relative)
            return path
        except OSError:
            self.issue("unreadable_file", relative, component)
            return None

    def document(self, relative: str, component: str) -> dict[str, Any]:
        path = self.file(relative, component)
        if path is None:
            return {}
        try:
            value = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(value, dict):
                raise ValueError("Expected object")
            return value
        except (OSError, ValueError):
            self.issue("invalid_json", relative, component)
            return {}

    def consumers(self, relative: str, component: str) -> None:
        registry = self.document(relative, component)
        try:
            if not isinstance(registry["scenarios"], dict) or not registry["scenarios"]:
                raise ValueError("No scenarios")
            for entry in registry["scenarios"].values():
                for path in entry["paths"].values():
                    self.file(path, component, entry["sha256"][PureWindowsPath(path).name])
        except (KeyError, TypeError, AttributeError, ValueError):
            self.issue("invalid_registry", relative, component)

    def pin(self, relative: str, component: str) -> dict[str, Any]:
        pin = self.document(relative, component)
        try:
            if not isinstance(pin.get("code_sha256"), dict):
                raise ValueError("Missing code manifest")
            for group in ("code_sha256", "adapter_sha256", "frontend_sha256", "release_tool_sha256"):
                for path, expected in pin.get(group, {}).items():
                    self.file(path, component, expected)
            for entries in pin.get("artifacts", {}).values():
                for entry in entries.values():
                    self.file(entry["path"], component, entry["sha256"])
        except (KeyError, TypeError, AttributeError, ValueError):
            self.issue("invalid_pin", relative, component)
        return pin

    def run(self, interactive_manifest: str) -> dict[str, Any]:
        inputs = self.document("packaging/inputs.json", "selected_inputs")
        try:
            entries = inputs["inputs"]
            if len(entries) != 10 or len({e["filename"] for e in entries}) != 10:
                self.issue("invalid_input_inventory", "packaging/inputs.json", "selected_inputs")
            for entry in entries:
                self.file(entry["path"], "selected_inputs", entry["sha256"])
        except (KeyError, TypeError):
            self.issue("invalid_input_inventory", "packaging/inputs.json", "selected_inputs")

        release = self.document("configs/release_current.json", "release")
        for field in ("config", "pin", "release_manifest", "semantic_review"):
            if field not in release:
                self.issue("missing_registry_field", "configs/release_current.json:" + field, "release")
            elif field in release:
                self.file(release[field], "release")
        pin = self.pin(release["pin"], "release") if isinstance(release.get("pin"), str) else {}
        if isinstance(release.get("config"), str):
            self.file(release["config"], "release", pin.get("config_sha256"))
            config = self.document(release["config"], "release")
            for field in ("benchmark", "gate_policy", "saved_results_manifest", "historical_revalidation"):
                if field in config:
                    hash_key = "cases_sha256" if field == "benchmark" else field + "_sha256"
                    self.file(config[field], "release", pin.get(hash_key))
            if "runtime_artifacts" in config:
                self.consumers(config["runtime_artifacts"], "release")

        legacy_registry = "configs/runtime_artifacts_current.json" if (self.root / "configs/runtime_artifacts_current.json").is_file() else "configs/runtime_artifacts.json"
        self.consumers(legacy_registry, "legacy_api")
        interactive_pin = self.pin(interactive_manifest, "interactive")
        current = interactive_pin.get("purpose") == "interactive_current_source"
        interactive_config = "configs/interactive/dashboard_live_v12.json" if current else "configs/interactive/dashboard_v1.json"
        self.file(interactive_config, "interactive", interactive_pin.get("config_sha256"))
        if not current:
            self.file("configs/release_current.json", "interactive", interactive_pin.get("release_registry_sha256"))
            for key in ("pin", "config"):
                if isinstance(release.get(key), str):
                    self.file(release[key], "interactive", interactive_pin.get("base_release_" + key + "_sha256"))
        else:
            self.file("pyproject.toml", "interactive", interactive_pin.get("dependency_spec_sha256"))
        interactive = self.document(interactive_config, "interactive")
        for field, hash_key in (("benchmark", "cases_sha256"), ("gate_policy", "gate_policy_sha256"),
                                ("runtime_artifacts", "runtime_artifacts_config_sha256")):
            if field in interactive:
                self.file(interactive[field], "interactive", interactive_pin.get(hash_key))
        if "runtime_artifacts" in interactive:
            self.consumers(interactive["runtime_artifacts"], "interactive")
        workspace = self.document("outputs/rebuild/20261202_workspace_ui_v3/workspace_manifest.json", "offline_workspace")
        for path, expected in workspace.get("files_sha256", {}).items():
            self.file(path, "offline_workspace", expected)
        viewer = self.document("configs/evaluation/benchmark_210_v15_viewer.json", "saved_study_viewer")
        for key in ("results", "sqlite"):
            if viewer.get(f"{key}_file"):
                self.file(viewer[f"{key}_file"], "saved_study_viewer", viewer.get(f"{key}_sha256"))
        historical_v19 = "outputs/experiments/integrated-final-v19-live-01"
        if not (self.root / historical_v19).is_dir():
            self.issue("missing_historical_archive", historical_v19, "release")
        dependencies = []
        pyproject = self.file("pyproject.toml", "dependencies")
        if pyproject:
            try:
                project = tomllib.loads(pyproject.read_text(encoding="utf-8-sig"))["project"]
                for requirement in project.get("dependencies", []):
                    name, expected = requirement.split("==", 1)
                    try:
                        installed = metadata.version(name)
                    except metadata.PackageNotFoundError:
                        installed = None
                    dependencies.append({"name": name, "expected": expected, "installed": installed})
                    if installed != expected:
                        self.issue("missing_dependency" if installed is None else "dependency_version_mismatch", name, "dependencies")
            except (ValueError, KeyError):
                self.issue("invalid_dependency_inventory", "pyproject.toml", "dependencies")
        self.issues.sort(key=lambda item: (item["component"], item["path"], item["code"]))
        modes = {name: {"status": "blocked" if any(i["component"] == component for i in self.issues) else "files_verified",
                       "ports": ports, "component": component}
                 for name, component, ports in (("offline_workspace", "offline_workspace", [8033]),
                     ("current_interactive_live", "interactive", [8032, 8034]),
                     ("saved_study_viewer", "saved_study_viewer", [8035]),
                     ("legacy_api", "legacy_api", [8000]), ("historical_v20", "release", [8031]))}
        modes["historical_v20"]["note"] = "DeepSeek is a separate saved study, never a replacement for missing v19 data."
        return {"schema_version": "installation-diagnostics/v1", "status": "blocked" if self.issues else "passed",
                "scope": "Declared files/hashes and direct dependencies only; not generation certification or semantic review.",
                "python_version": sys.version.split()[0], "files_verified": len(self.verified),
                "issues": self.issues, "dependencies": dependencies, "modes": modes,
                "llm_calls": 0, "network_calls": 0, "env_read": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print complete structured diagnostics")
    parser.add_argument("--output", type=Path, help="Save JSON to a NEW file; never overwrite")
    parser.add_argument("--interactive-manifest", default="configs/interactive/runtime_manifest_live_ui_20261202_v1.json")
    args = parser.parse_args()
    result = InstallationCheck(ROOT).run(args.interactive_manifest)
    serialized = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(serialized + "\n")
    if args.json:
        print(serialized)
    else:
        print(f"Installation: {result['status']}; {result['files_verified']} declared files verified")
        for name, mode in result["modes"].items():
            print(f"Mode {name} {mode['ports']}: {mode['status']}")
        for item in result["issues"]:
            print(f"[{item['component']}] {item['code']}: {item['path']}")
        print(result["scope"])
    return 1 if result["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
