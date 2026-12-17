#!/usr/bin/env python3
"""Compare src/server.mjs route->grant tables against upstream native_http.py via Python AST.

Usage:
  python3 scripts/check-route-drift.py --upstream-file /path/to/native_http.py [--server-file src/server.mjs]
  python3 scripts/check-route-drift.py --upstream-stdin [--server-file src/server.mjs]
"""

import argparse
import ast
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_SERVER_MJS = HERE.parent / "src" / "server.mjs"


def _extract_string_collection(node):
    """Extract a list of string literals from set/frozenset/list/tuple/single-str AST nodes."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, (ast.Set, ast.List, ast.Tuple)):
        out = []
        for elt in node.elts:
            if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str)):
                raise ValueError(f"non-string literal element in collection: {ast.dump(elt)}")
            out.append(elt.value)
        return out
    if isinstance(node, ast.Call):
        fn = node.func
        fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else None)
        if fn_name in ("frozenset", "set", "tuple", "list"):
            if len(node.args) == 0:
                return []
            if len(node.args) == 1:
                return _extract_string_collection(node.args[0])
    raise ValueError(f"unsupported collection AST node: {ast.dump(node)}")


def _extract_dict_routes(node):
    """Extract {route_key: sorted_http_methods} from a Python dict or set AST node."""
    routes = {}
    if isinstance(node, ast.Dict):
        for k_node, v_node in zip(node.keys, node.values):
            if not (isinstance(k_node, ast.Constant) and isinstance(k_node.value, str)):
                raise ValueError(f"non-string dict key in PROFILE_COLLECTION_ROUTES: {ast.dump(k_node)}")
            key = k_node.value
            if key.startswith("/api/profiles/"):
                key = key[len("/api/profiles/"):]
            methods = sorted({m.upper() for m in _extract_string_collection(v_node)})
            routes[key] = methods
        return routes
    raise ValueError(f"PROFILE_COLLECTION_ROUTES must be a dict mapping route -> methods, got {type(node).__name__}")


def parse_upstream_native_http(source_text):
    """Parse PROFILE_COLLECTION_ROUTES (dict) and optional AUDIO_STREAM_PATHS from upstream Python source."""
    tree = ast.parse(source_text)
    collection_routes = None
    audio_stream_paths = None

    for stmt in tree.body:
        targets = []
        value = None
        if isinstance(stmt, ast.Assign):
            targets = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            targets = [stmt.target.id]
            value = stmt.value
        if value is None:
            continue
        for name in targets:
            if name in ("PROFILE_COLLECTION_ROUTES", "_PROFILE_COLLECTION_ROUTES"):
                collection_routes = _extract_dict_routes(value)
            elif name in ("AUDIO_STREAM_PATHS", "_AUDIO_STREAM_PATHS", "INTERACTIVE_WS_PATHS"):
                audio_stream_paths = sorted(set(_extract_string_collection(value)))

    if collection_routes is None:
        raise ValueError("PROFILE_COLLECTION_ROUTES assignment not found in upstream native_http.py")

    return {
        "collectionRoutes": collection_routes,
        "audioStreamPaths": audio_stream_paths,
    }


def extract_server_routes(server_source):
    """Extract PROFILE_COLLECTION_ROUTES (keys + methods), INTERACTIVE_WS_PATHS, SKIP_JSON_BODY_INSPECT_PATHS."""
    col_match = re.search(r"const\s+PROFILE_COLLECTION_ROUTES\s*=\s*\{([\s\S]*?)\n\}", server_source)
    ws_match = re.search(r"const\s+INTERACTIVE_WS_PATHS\s*=\s*new\s+Set\(\[([\s\S]*?)\]\)", server_source)
    skip_match = re.search(r"const\s+SKIP_JSON_BODY_INSPECT_PATHS\s*=\s*new\s+Set\(\[([\s\S]*?)\]\)", server_source)

    collection_routes = {}
    if col_match:
        entry_re = re.compile(r"(?:['\"]([^'\"]+)['\"]|([A-Za-z0-9_-]+))\s*:\s*new\s+Set\(\[([^\]]*)\]\)")
        for m in entry_re.finditer(col_match.group(1)):
            key = m.group(1) if m.group(1) is not None else m.group(2)
            methods = sorted({mm.upper() for mm in re.findall(r"['\"]([A-Za-z]+)['\"]", m.group(3))})
            collection_routes[key] = methods

    interactive_ws = sorted(set(re.findall(r"['\"]([^'\"]+)['\"]", ws_match.group(1)))) if ws_match else []
    skip_body_inspect = sorted(set(re.findall(r"['\"]([^'\"]+)['\"]", skip_match.group(1)))) if skip_match else []

    return {
        "collectionRoutes": collection_routes,
        "interactiveWs": interactive_ws,
        "skipBodyInspect": skip_body_inspect,
    }


def check_route_drift(upstream_source, server_source):
    server = extract_server_routes(server_source)
    upstream = parse_upstream_native_http(upstream_source)

    srv_cols = server["collectionRoutes"]
    up_cols = upstream["collectionRoutes"]

    missing_in_server = sorted(k for k in up_cols if k not in srv_cols)
    missing_in_upstream = sorted(k for k in srv_cols if k not in up_cols)
    method_drift = {}
    for k in sorted(set(up_cols) & set(srv_cols)):
        if srv_cols[k] != up_cols[k]:
            method_drift[k] = {"server": srv_cols[k], "upstream": up_cols[k]}

    missing_ws_in_server = []
    if upstream["audioStreamPaths"] is not None:
        srv_ws = set(server["interactiveWs"])
        missing_ws_in_server = sorted(p for p in upstream["audioStreamPaths"] if p not in srv_ws)

    ok = (
        len(missing_in_server) == 0
        and len(missing_in_upstream) == 0
        and len(method_drift) == 0
        and len(missing_ws_in_server) == 0
    )

    return {
        "ok": ok,
        "server": {
            "collectionRoutes": sorted(srv_cols.keys()),
            "collectionMethods": srv_cols,
            "interactiveWs": server["interactiveWs"],
            "skipBodyInspect": server["skipBodyInspect"],
        },
        "upstreamCollections": sorted(up_cols.keys()),
        "upstreamMethods": up_cols,
        "upstreamAudioStreamPaths": upstream["audioStreamPaths"],
        "missingInServer": missing_in_server,
        "missingInUpstream": missing_in_upstream,
        "methodDrift": method_drift,
        "missingWsInServer": missing_ws_in_server,
    }


def main():
    ap = argparse.ArgumentParser(description="Check route->grant drift against upstream native_http.py")
    src_grp = ap.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--upstream-file", help="Path to upstream native_http.py")
    src_grp.add_argument("--upstream-stdin", action="store_true", help="Read upstream native_http.py from stdin")
    ap.add_argument("--server-file", default=str(DEFAULT_SERVER_MJS), help="Path to src/server.mjs")
    args = ap.parse_args()

    try:
        upstream_source = sys.stdin.read() if args.upstream_stdin else pathlib.Path(args.upstream_file).read_text(encoding="utf-8")
        server_source = pathlib.Path(args.server_file).read_text(encoding="utf-8")
        res = check_route_drift(upstream_source, server_source)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        sys.exit(1)

    print(json.dumps(res, indent=2))
    sys.exit(0 if res["ok"] else 1)


if __name__ == "__main__":
    main()
