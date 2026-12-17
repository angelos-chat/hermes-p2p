#!/usr/bin/env python3
"""Regenerate committed Python parity transcripts from the pre-extraction source module (D6).

Note: `test/reference/transcripts.json` is committed in-repo so `test/parity.test.mjs`
runs standalone without any external checkout. This helper is only used when
regenerating transcripts against a pre-extraction deployment checkout (`HERMES_REPO`).

Offline, stdlib-only, touches no database or Sentry, uses only a disposable temp
state directory, and writes deterministic golden transcripts to
test/reference/transcripts.json.

Usage:
  HERMES_REPO=/path/to/pre-extraction-checkout python3 test/reference/generate.py
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest import mock

HERE = Path(__file__).resolve().parent
DEFAULT_OUT = HERE / "transcripts.json"

FIXED_SERVER_SEED_HEX = "11" * 32
FIXED_NOW = 1767225600  # 2026-01-01T00:00:00Z
FIXED_T_HEX_1 = "42" * 32
FIXED_T_HEX_2 = "7a" * 32


def load_p2p(hermes_repo: Path):
    p2p_py = hermes_repo / "lib" / "p2p.py"
    if not p2p_py.is_file():
        raise SystemExit(f"error: {p2p_py} not found; set HERMES_REPO to a checkout containing lib/p2p.py")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("ref_hermes_p2p", str(p2p_py))
    if spec is None or spec.loader is None:
        raise SystemExit(f"error: could not load {p2p_py}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_transcripts(p2p, p2p_py_path: Path) -> dict:
    # 1. Ed25519 seeds -> pubkeys
    seed_inputs = [
        ("rfc8032-vec1", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        ("rfc8032-vec2", "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
        ("rfc8032-vec3", "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"),
        ("rfc8032-vec1024", "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5"),
        ("rfc8032-sha-abc", "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"),
        ("fixed-server", FIXED_SERVER_SEED_HEX),
        ("fixed-zero", "00" * 32),
        ("fixed-ff", "ff" * 32),
    ]
    ed25519_seeds = []
    for name, seed_hex in seed_inputs:
        raw = bytes.fromhex(seed_hex)
        ed25519_seeds.append({
            "name": name,
            "seed_hex": seed_hex,
            "public_key_hex": p2p.ed25519_public_key(raw).hex(),
            "seed_sha256": hashlib.sha256(raw).hexdigest(),
        })

    fixed_server_pk = p2p.ed25519_public_key(bytes.fromhex(FIXED_SERVER_SEED_HEX)).hex()

    # 2. Bootstrap & config_sha
    boot_inputs = [
        "",
        "127.0.0.1:49800",
        "127.0.0.1:49800, 10.0.0.1:49737",
        "88.99.3.86@node1.hyperdht.org:49737,142.93.90.113@node2.hyperdht.org:49737",
    ]
    bootstrap_cases = []
    for raw_b in boot_inputs:
        parsed = p2p.parse_bootstrap_list(raw_b)
        bootstrap_cases.append({
            "raw": raw_b,
            "parsed": parsed,
            "config_sha": p2p.config_sha(parsed),
        })

    # 3. TTL cases
    ttl_valid = []
    for raw_t in ["1s", "90s", "10m", "1h", "1h30m", "24h", "1d", "600", "2m30s"]:
        ttl_valid.append({"raw": raw_t, "seconds": p2p.parse_ttl_secs(raw_t)})
    ttl_invalid = ["", "0s", "25h", "86401", "-10s", "10w", "abc"]
    for raw_t in ttl_invalid:
        try:
            p2p.parse_ttl_secs(raw_t)
            raise AssertionError(f"expected TTL error for {raw_t!r}")
        except ValueError:
            pass

    # 4. Label & name_hint cases
    label_valid = []
    for raw_l in ["", "  MacBook Pro  ", "Phone (Work) #1", "café-设备", "a" * 128]:
        label_valid.append({"raw": raw_l, "normalized": p2p.validate_label(raw_l)})
    label_invalid = ["bad\nline", "bad\x1besc", "bad\x00nul", "bad\u2028sep", "bad\u00a0nbsp", "x" * 129]
    for raw_l in label_invalid:
        try:
            p2p.validate_label(raw_l)
            raise AssertionError(f"expected label error for {raw_l!r}")
        except ValueError:
            pass

    name_hint_cases = []
    for raw_h in ["", "  prod-box  ", "my\nbox\x001", "a" * 80, "   "]:
        name_hint_cases.append({"raw": raw_h, "sanitized": p2p.sanitize_name_hint(raw_h)})

    # 5. Fixed invite derivations & encodings
    invites_fixed = []
    invite_specs = [
        ("minimal", fixed_server_pk, FIXED_T_HEX_1, FIXED_NOW + 600, None, None),
        ("full", fixed_server_pk, FIXED_T_HEX_2, FIXED_NOW + 3600, "prod-eu", ["127.0.0.1:49800", "10.0.0.2:49737"]),
    ]
    for name, spk, t_hex, exp, hint, boot in invite_specs:
        t_bytes = bytes.fromhex(t_hex)
        mat = p2p.derive_invite_material(t_bytes)
        code, payload_json = p2p.encode_invite_with_payload(spk, t_bytes, exp, name_hint=hint, bootstrap=boot)
        dec = p2p.decode_invite(code)
        invites_fixed.append({
            "name": name,
            "input": {"s": spk, "t_hex": t_hex, "e": exp, "n": hint, "b": boot},
            "expected": {
                "code": code,
                "payload_json": payload_json,
                "id": mat["id"],
                "listener_seed_hex": mat["listener_seed_hex"],
                "listener_public_key_hex": mat["listener_public_key_hex"],
                "auth_hex": mat["auth_hex"],
                "auth_b64u": mat["auth_b64u"],
                "auth_sha256": mat["auth_sha256"],
                "decoded_s": dec["s"],
                "decoded_e": dec["e"],
                "decoded_n": dec["n"],
                "decoded_b": dec["b"],
            },
        })

    # 6. Allowlist & revoked raw-bytes parsing
    ka = "aa" * 32
    kb = "bb" * 32
    kc = "cc" * 32
    raw_allow = (
        f"# header comment\r\n"
        f"  {ka.upper()}  # MacBook Pro\r\n"
        f"\r\n"
        f"{ka} # duplicate\n"
        f"not-valid # bad 1\n"
        f"{kb}\n"
        f"short # bad 2\r\n"
    ).encode("utf-8")
    allow_parsed = p2p.parse_allowlist_bytes(raw_allow)
    allowlist_parsing = {
        "raw_b64": base64.b64encode(raw_allow).decode("ascii"),
        "entries": allow_parsed["entries"],
        "sha256": allow_parsed["sha256"],
        "bad_lines": allow_parsed["bad_lines"],
        "duplicates": allow_parsed["duplicates"],
    }

    rev_samples = [
        ("valid_crlf", f"# revoked\r\n  {kc.upper()}  # old\r\n{kb}\n".encode("utf-8")),
        ("bom_rejected", b"\xef\xbb\xbf" + f"{ka}\n".encode("utf-8")),
        ("trailing_cr_rejected", f"{ka}\r".encode("utf-8")),
        ("nul_rejected", f"{ka}\x00\n".encode("utf-8")),
        ("malformed_line", b"not-a-hex-key\n"),
    ]
    revoked_parsing = []
    for name, raw in rev_samples:
        r = p2p.parse_revoked_bytes(raw)
        revoked_parsing.append({
            "name": name,
            "raw_b64": base64.b64encode(raw).decode("ascii"),
            "ok": r["ok"],
            "keys": sorted(r["keys"]),
            "sha256": r["sha256"],
        })

    # 7. Disposable temp state dir workflow: exact file bytes + list/status JSON parity
    tmp = Path(tempfile.mkdtemp(prefix="hermes-p2p-ref-"))
    try:
        state_dir = tmp / "state"
        state_dir.mkdir(mode=0o700)
        os.chmod(state_dir, 0o700)
        seed_path = state_dir / "server.seed"
        seed_path.write_text(FIXED_SERVER_SEED_HEX + "\n", encoding="ascii")
        os.chmod(seed_path, 0o600)

        pub, created = p2p.create_or_read_key(state_dir)
        assert pub == fixed_server_pk and created is False
        allow_after_key = (state_dir / "allow.txt").read_bytes()

        p1 = p2p.pair_device(state_dir, ka.upper(), "MacBook")
        allow_after_pair1 = (state_dir / "allow.txt").read_bytes()
        p1_dup = p2p.pair_device(state_dir, ka, "MacBook")
        p1_upd = p2p.pair_device(state_dir, ka, "MacBook Pro")
        allow_after_upd = (state_dir / "allow.txt").read_bytes()
        p2 = p2p.pair_device(state_dir, kb, "")
        allow_after_pair2 = (state_dir / "allow.txt").read_bytes()

        # Add a fixed redeemed record
        red_dir = state_dir / "redeemed"
        red_dir.mkdir(mode=0o700)
        os.chmod(red_dir, 0o700)
        red_id = "abcdef0123456789abcdef0123456789"
        red_rec = {
            "version": 1,
            "id": red_id,
            "device_public_key": kc,
            "label": "iPhone",
            "redeemed_at": FIXED_NOW - 100,
            "invite_created_at": FIXED_NOW - 300,
            "invite_expires_at": FIXED_NOW + 300,
        }
        red_bytes = (json.dumps(red_rec, indent=2) + "\n").encode("utf-8")
        red_file = red_dir / f"{red_id}.json"
        red_file.write_bytes(red_bytes)
        os.chmod(red_file, 0o600)

        # Create a deterministic invite using patched secrets.token_bytes
        with mock.patch.object(p2p.secrets, "token_bytes", return_value=bytes.fromhex(FIXED_T_HEX_1)):
            inv_res = p2p.create_invite(
                state_dir,
                label="iPad",
                ttl_secs=600,
                name_hint="default",
                bootstrap=["127.0.0.1:49800"],
                now=FIXED_NOW,
            )
        inv_disk_bytes = (state_dir / "invites" / f"{inv_res['id']}.json").read_bytes()

        # Effective devices + redeemed + invites snapshots at FIXED_NOW
        eff_before = p2p.read_effective_devices(state_dir, server_pk=fixed_server_pk)
        red_info = p2p.read_redeemed(state_dir, server_pk=fixed_server_pk)
        inv_info = p2p.read_invites(state_dir, redeemed_ids=set(red_info["records"].keys()), now=FIXED_NOW)

        paired_json = []
        for e in eff_before["entries"]:
            item = {"key": e["key"], "label": e["label"], "source": e["source"]}
            if "invite_id" in e:
                item["invite_id"] = e["invite_id"]
            if "redeemed_at" in e:
                item["redeemed_at"] = e["redeemed_at"]
            paired_json.append(item)

        list_snapshot = {
            "paired": paired_json,
            "pending_invites": [
                {
                    "id": p["id"],
                    "label": p["label"],
                    "expires_at": p["expires_at"],
                    "remaining_s": p["remaining_s"],
                    "listening": False,
                    "state": "pending",
                }
                for p in inv_info["pending"]
            ],
            "expired_invites": [],
            "revoked_count": len(eff_before["revoked"]["keys"]),
            "bad_lines": eff_before["allow"]["bad_lines"],
            "allow_sha": eff_before["allow"]["sha256"],
            "redeemed_sha": red_info["sha256"],
            "revoked_sha": eff_before["revoked"]["sha256"],
        }

        # Real CLI `list --json` and `status --json` golden outputs from reference CLI
        # Capture on a clean state without time-dependent pending invite remaining_s, plus explicit invite-revoke cases!
        cli_state = tmp / "cli_state"
        cli_state.mkdir(mode=0o700)
        os.chmod(cli_state, 0o700)
        (cli_state / "server.seed").write_text(FIXED_SERVER_SEED_HEX + "\n", encoding="ascii")
        os.chmod(cli_state / "server.seed", 0o600)
        p2p.create_or_read_key(cli_state)
        p2p.pair_device(cli_state, ka, "MacBook Pro")
        cli_red_dir = cli_state / "redeemed"
        cli_red_dir.mkdir(mode=0o700)
        os.chmod(cli_red_dir, 0o700)
        (cli_red_dir / f"{red_id}.json").write_bytes(red_bytes)
        os.chmod(cli_red_dir / f"{red_id}.json", 0o600)

        clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp), "TMPDIR": str(tmp), "LANG": "C.UTF-8"}
        cli_list_proc = subprocess.run(
            [sys.executable, "-I", str(p2p_py_path), "--state", str(cli_state), "list", "--json"],
            capture_output=True, text=True, check=True, env=clean_env,
        )
        cli_list_json = json.loads(cli_list_proc.stdout)
        cli_status_proc = subprocess.run(
            [sys.executable, "-I", str(p2p_py_path), "--state", str(cli_state), "status", "--json"],
            capture_output=True, text=True, check=True, env=clean_env,
        )
        cli_status_json = json.loads(cli_status_proc.stdout)

        # Golden invite-revoke transcripts: (a) pending invite, (b) already-redeemed invite
        with mock.patch.object(p2p.secrets, "token_bytes", return_value=bytes.fromhex(FIXED_T_HEX_2)):
            inv_pending = p2p.create_invite(cli_state, label="revoke-me", ttl_secs=600, now=FIXED_NOW)
        revoke_pending_res = p2p.revoke_invite(cli_state, inv_pending["id"], wait_secs=0.0)
        revoke_redeemed_res = p2p.revoke_invite(cli_state, red_id, wait_secs=0.0)
        revoked_after_inv_revoke = (cli_state / "revoked.txt").read_bytes()

        # Unpair allow key kb, then unpair redeemed key kc (writes revoked.txt), then re-pair kc (unrevokes)
        u_allow = p2p.unpair_device(state_dir, kb, wait_secs=0.0)
        allow_after_unpair_kb = (state_dir / "allow.txt").read_bytes()

        u_red = p2p.unpair_device(state_dir, "iPhone", wait_secs=0.0)
        revoked_after_unpair_kc = (state_dir / "revoked.txt").read_bytes()

        p_unrev = p2p.pair_device(state_dir, kc, "iPhone Restored")
        allow_after_unrev = (state_dir / "allow.txt").read_bytes()
        revoked_after_unrev = (state_dir / "revoked.txt").read_bytes()

        state_workflow = {
            "fixed_server_seed_hex": FIXED_SERVER_SEED_HEX,
            "fixed_server_pk": fixed_server_pk,
            "fixed_now": FIXED_NOW,
            "fixed_t_hex": FIXED_T_HEX_1,
            "fixed_t_hex_2": FIXED_T_HEX_2,
            "keys": {"ka": ka, "kb": kb, "kc": kc},
            "redeemed_record": red_rec,
            "redeemed_sha": red_info["sha256"],
            "allow_after_key_b64": base64.b64encode(allow_after_key).decode("ascii"),
            "pair1": p1,
            "allow_after_pair1_b64": base64.b64encode(allow_after_pair1).decode("ascii"),
            "pair1_dup": p1_dup,
            "pair1_upd": p1_upd,
            "allow_after_upd_b64": base64.b64encode(allow_after_upd).decode("ascii"),
            "pair2": p2,
            "allow_after_pair2_b64": base64.b64encode(allow_after_pair2).decode("ascii"),
            "invite_created": inv_res,
            "invite_file_b64": base64.b64encode(inv_disk_bytes).decode("ascii"),
            "list_snapshot": list_snapshot,
            "cli_list_json": cli_list_json,
            "cli_status_json": cli_status_json,
            "revoke_pending": revoke_pending_res,
            "revoke_redeemed": revoke_redeemed_res,
            "revoked_after_inv_revoke_b64": base64.b64encode(revoked_after_inv_revoke).decode("ascii"),
            "unpair_allow": u_allow,
            "allow_after_unpair_kb_b64": base64.b64encode(allow_after_unpair_kb).decode("ascii"),
            "unpair_redeemed": u_red,
            "revoked_after_unpair_kc_b64": base64.b64encode(revoked_after_unpair_kc).decode("ascii"),
            "pair_unrevoke": p_unrev,
            "allow_after_unrev_b64": base64.b64encode(allow_after_unrev).decode("ascii"),
            "revoked_after_unrev_b64": base64.b64encode(revoked_after_unrev).decode("ascii"),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return {
        "schema_version": 1,
        "source_commit": "73701dd",
        "ed25519_seeds": ed25519_seeds,
        "bootstrap_cases": bootstrap_cases,
        "ttl_valid": ttl_valid,
        "ttl_invalid": ttl_invalid,
        "label_valid": label_valid,
        "label_invalid": label_invalid,
        "name_hint_cases": name_hint_cases,
        "invites_fixed": invites_fixed,
        "allowlist_parsing": allowlist_parsing,
        "revoked_parsing": revoked_parsing,
        "state_workflow": state_workflow,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate golden Python parity transcripts from lib/p2p.py.")
    ap.add_argument("--hermes-repo", default=os.environ.get("HERMES_REPO", ""), help="Path to source repo containing lib/p2p.py")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="Output JSON path")
    args = ap.parse_args()
    if not args.hermes_repo:
        raise SystemExit("error: pass --hermes-repo or set HERMES_REPO")
    repo_path = Path(args.hermes_repo).resolve()
    p2p = load_p2p(repo_path)
    doc = build_transcripts(p2p, repo_path / "lib" / "p2p.py")
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote golden transcripts to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
