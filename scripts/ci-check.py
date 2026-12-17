#!/usr/bin/env python3
"""Static validator for .gitlab-ci.yml.

Validates:
  1. Real YAML parsing via PyYAML (yaml.safe_load).
  2. Every job image, service image, and *_IMAGE variable (except explicit
     REPLACE_IN_CI_VARIABLES placeholders) is pinned by @sha256:<64-hex>.
  3. Every script / before_script / after_script block parses cleanly with `sh -n`
     (and `shellcheck -s sh` when installed or --require-shellcheck is passed).
  4. No top-level `! cmd` lines (which silently never fail a GitLab CI job under `set -e`).
  5. No accidentally YAML-folded multi-command invocations (e.g. `--smoke-test node --test`).
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError as exc:
    sys.stderr.write(
        f"ci-check.py: ERROR: PyYAML is required ({exc}). "
        "Install python3-yaml or PyYAML in a venv.\n"
    )
    sys.exit(2)

RESERVED_TOP_LEVEL = {
    "stages",
    "variables",
    "default",
    "workflow",
    "include",
    "image",
    "services",
    "before_script",
    "after_script",
    "cache",
    "artifacts",
    "pages",
    "spec",
}

DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
BANG_LINE_RE = re.compile(r"^[ \t]*![ \t]+")


def expand_vars(value: str, env_map: dict[str, str]) -> str:
    def _rep(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name in env_map:
            return str(env_map[name])
        return match.group(0)

    out = str(value)
    for _ in range(5):
        nxt = VAR_REF_RE.sub(_rep, out)
        if nxt == out:
            break
        out = nxt
    return out


def flatten_scripts(node) -> list[str]:
    if node is None:
        return []
    if isinstance(node, str):
        return [node]
    if isinstance(node, list):
        out: list[str] = []
        for item in node:
            out.extend(flatten_scripts(item))
        return out
    raise ValueError(f"unsupported script node type: {type(node).__name__}")


def expand_matrix(job: dict) -> list[dict[str, str]]:
    parallel = job.get("parallel")
    if not isinstance(parallel, dict) or "matrix" not in parallel:
        return [{}]
    combos: list[dict[str, str]] = []
    for entry in parallel["matrix"]:
        if not isinstance(entry, dict):
            continue
        keys = list(entry.keys())
        val_lists = [
            v if isinstance(v, list) else [v] for v in (entry[k] for k in keys)
        ]
        for prod in itertools.product(*val_lists):
            combos.append({k: str(v) for k, v in zip(keys, prod)})
    return combos or [{}]


def extract_image_str(img_node) -> str | None:
    if isinstance(img_node, str):
        return img_node
    if isinstance(img_node, dict) and isinstance(img_node.get("name"), str):
        return img_node["name"]
    return None


def check_ci_file(
    ci_path: str,
    shellcheck_bin: str | None = None,
    require_shellcheck: bool = False,
) -> dict:
    errors: list[str] = []
    warnings: list[str] = []

    with open(ci_path, "r", encoding="utf-8") as fh:
        raw_text = fh.read()

    try:
        doc = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        return {
            "ok": False,
            "file": ci_path,
            "jobs": 0,
            "images_checked": 0,
            "script_blocks_checked": 0,
            "shellcheck_used": False,
            "errors": [f"YAML parse error: {exc}"],
            "warnings": [],
        }

    if not isinstance(doc, dict):
        return {
            "ok": False,
            "file": ci_path,
            "jobs": 0,
            "images_checked": 0,
            "script_blocks_checked": 0,
            "shellcheck_used": False,
            "errors": ["top-level .gitlab-ci.yml document must be a YAML mapping"],
            "warnings": [],
        }

    top_vars: dict[str, str] = {}
    if isinstance(doc.get("variables"), dict):
        for k, v in doc["variables"].items():
            if isinstance(v, dict) and "value" in v:
                top_vars[str(k)] = str(v["value"])
            elif v is not None:
                top_vars[str(k)] = str(v)

    sc_bin = shellcheck_bin or shutil.which("shellcheck")
    if require_shellcheck and not sc_bin:
        errors.append("shellcheck required (--require-shellcheck) but not found on PATH")

    images_checked = 0
    script_blocks_checked = 0
    jobs_checked = 0

    # Check top-level *_IMAGE variables (excluding documented CI-variable placeholders)
    for k, v in top_vars.items():
        if k.endswith("_IMAGE") or k.endswith("_IMAGE_DIGEST"):
            if "REPLACE_IN_CI_VARIABLES" in v:
                continue
            images_checked += 1
            if not DIGEST_PIN_RE.search(v):
                errors.append(f"variable {k} is not pinned by @sha256:<64-hex>: {v!r}")

    default_img = extract_image_str(doc.get("default", {}).get("image") if isinstance(doc.get("default"), dict) else doc.get("image"))

    for key, val in doc.items():
        if key in RESERVED_TOP_LEVEL or str(key).startswith("."):
            continue
        if not isinstance(val, dict):
            continue
        jobs_checked += 1

        job_vars = dict(top_vars)
        if isinstance(val.get("variables"), dict):
            for vk, vv in val["variables"].items():
                if isinstance(vv, dict) and "value" in vv:
                    job_vars[str(vk)] = str(vv["value"])
                elif vv is not None:
                    job_vars[str(vk)] = str(vv)

        matrix_envs = expand_matrix(val)

        # 1. Check job image & services across matrix combinations
        raw_img = extract_image_str(val.get("image")) or default_img
        if not raw_img:
            errors.append(f"job '{key}' has no image: defined")
        else:
            for m_env in matrix_envs:
                merged = {**job_vars, **m_env}
                resolved = expand_vars(raw_img, merged)
                images_checked += 1
                if not DIGEST_PIN_RE.search(resolved):
                    errors.append(
                        f"job '{key}' image is not pinned by @sha256:<64-hex>: {resolved!r} (from {raw_img!r})"
                    )

        services = val.get("services") or []
        if isinstance(services, list):
            for svc in services:
                raw_svc = extract_image_str(svc)
                if not raw_svc:
                    continue
                for m_env in matrix_envs:
                    merged = {**job_vars, **m_env}
                    resolved_svc = expand_vars(raw_svc, merged)
                    images_checked += 1
                    if not DIGEST_PIN_RE.search(resolved_svc):
                        errors.append(
                            f"job '{key}' service image is not pinned by @sha256:<64-hex>: {resolved_svc!r}"
                        )

        # 2. Extract and validate every before_script / script / after_script block
        resolved_job_images = [
            expand_vars(raw_img, {**job_vars, **m_env}) for m_env in matrix_envs
        ] if raw_img else []
        uses_official_python_img = any(
            re.match(r"^(?:docker\.io/(?:library/)?)?python:", img) for img in resolved_job_images
        )

        for section in ("before_script", "script", "after_script"):
            if section not in val:
                continue
            try:
                items = flatten_scripts(val[section])
            except ValueError as exc:
                errors.append(f"job '{key}' {section}: {exc}")
                continue

            combined_lines: list[str] = []
            for idx, item in enumerate(items):
                script_blocks_checked += 1
                # Check each line for `! cmd` (never fails under GitLab's `set -e`)
                for line_no, line in enumerate(item.splitlines(), start=1):
                    if BANG_LINE_RE.match(line):
                        errors.append(
                            f"job '{key}' {section}[{idx}] line {line_no}: leading '! cmd' never fails under set -e: {line.strip()!r}"
                        )

                # Detect accidentally YAML-folded command chains inside sh -c / single-line scalars
                if "--smoke-test" in item and ("node --test" in item or "selftest.mjs" in item):
                    for line in item.splitlines():
                        if "--smoke-test" in line and ("node --test" in line or "selftest.mjs" in line):
                            errors.append(
                                f"job '{key}' {section}[{idx}]: commands appear YAML-folded onto one line: {line.strip()!r}"
                            )

                # Validate individual item with `sh -n`
                r_sh = subprocess.run(
                    ["sh", "-n"],
                    input=item + "\n",
                    text=True,
                    capture_output=True,
                    check=False,
                )
                if r_sh.returncode != 0:
                    errors.append(
                        f"job '{key}' {section}[{idx}] failed `sh -n`: {(r_sh.stderr or r_sh.stdout).strip()}"
                    )
                combined_lines.append(item)

            joined_section = "\n".join(combined_lines)
            if (
                uses_official_python_img
                and re.search(r"\bapt-get\b[^\n]*\bpython3-yaml\b", joined_section)
                and re.search(r"(?:^|[;&|\s])python3\s+", joined_section, re.MULTILINE)
            ):
                errors.append(
                    f"job '{key}' {section}: official python:* image installs apt python3-yaml into /usr/bin/python3, "
                    "which is invisible to /usr/local/bin/python3; use debian:trixie-slim, /usr/bin/python3, or a venv"
                )

            if combined_lines and sc_bin:
                # Run shellcheck on the combined section script (CI Runner executes items sequentially in one shell)
                script_body = (
                    "#!/bin/sh\n"
                    "# shellcheck disable=SC2154\n"
                    "set -eu\n"
                    + "\n".join(combined_lines)
                    + "\n"
                )
                with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as tf:
                    tf.write(script_body)
                    tmp_sh = tf.name
                try:
                    r_sc = subprocess.run(
                        [sc_bin, "-s", "sh", "-S", "warning", tmp_sh],
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    if r_sc.returncode != 0:
                        msg = (r_sc.stdout or r_sc.stderr).strip().replace(tmp_sh, f"{key}:{section}")
                        errors.append(f"job '{key}' {section} failed shellcheck:\n{msg}")
                finally:
                    try:
                        os.unlink(tmp_sh)
                    except OSError:
                        pass

    return {
        "ok": len(errors) == 0,
        "file": ci_path,
        "jobs": jobs_checked,
        "images_checked": images_checked,
        "script_blocks_checked": script_blocks_checked,
        "shellcheck_used": bool(sc_bin),
        "errors": errors,
        "warnings": warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate .gitlab-ci.yml (YAML, digest pins, sh -n, shellcheck, ! cmd).")
    parser.add_argument("--file", default=".gitlab-ci.yml", help="Path to .gitlab-ci.yml")
    parser.add_argument("--shellcheck-bin", default=None, help="Path to shellcheck binary")
    parser.add_argument("--require-shellcheck", action="store_true", help="Fail if shellcheck is unavailable")
    args = parser.parse_args()

    res = check_ci_file(
        args.file,
        shellcheck_bin=args.shellcheck_bin,
        require_shellcheck=args.require_shellcheck,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
