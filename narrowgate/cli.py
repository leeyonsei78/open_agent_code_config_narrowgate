"""Command-line interface — Phase 1: ``narrowgate admit|scan|verify|explain``.

Examples
--------
    narrowgate scan ./repo
    narrowgate admit ./repo --baseline moderate --key-hex <hex> --manifest admit.json
    narrowgate verify admit.json ./repo --key-hex <hex> --baseline moderate
    narrowgate explain ./repo --baseline moderate

Exit codes: ``0`` admit / ok, ``3`` rewrite, ``2`` reject (quarantine), ``1`` usage or I/O error.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

from . import __version__
from .artifacts import enumerate_bundle
from .attest.manifest import AdmissionRecord
from .attest.verify import check_expiry, verify_signature, verify_signature_ed25519
from .gate.admission import Verdict, admit_bundle_full, admission_record
from .lattice import Authority, le
from .merge import effective_authority, project_artifact
from .parsers.dialects import must_parse_artifact
from .policy import BASELINE_NAMES, baseline as build_baseline

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_REJECT = 2
EXIT_REWRITE = 3


def _now_iso(now: str | None) -> str:
    if now:
        return now
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _resolve_baseline(name: str) -> Authority:
    if name not in BASELINE_NAMES:
        raise SystemExit(f"unknown baseline {name!r}; expected one of {BASELINE_NAMES}")
    return build_baseline(name)


def _key_from_args(args: argparse.Namespace) -> bytes | None:
    if getattr(args, "key_hex", None):
        return bytes.fromhex(args.key_hex)
    if getattr(args, "key_file", None):
        return Path(args.key_file).read_bytes()
    return None


def _verdict_exit(verdict: Verdict) -> int:
    if verdict is Verdict.ADMIT:
        return EXIT_OK
    if verdict is Verdict.REWRITE:
        return EXIT_REWRITE
    return EXIT_REJECT


def cmd_scan(args: argparse.Namespace) -> int:
    enumeration = enumerate_bundle(args.root)
    payload = {
        "root": enumeration.root,
        "digest": enumeration.digest,
        "file_count": enumeration.file_count,
        "artifact_count": enumeration.artifact_count,
        "issues": list(enumeration.issues),
        "entries": [
            {
                "path": e.path,
                "kind": e.kind,
                "size": e.size,
                "sha256": e.sha256,
                "link_target": e.link_target,
                "artifact_type": e.artifact_type,
                "source_role": e.source_role,
                "flags": list(e.flags),
            }
            for e in enumeration.entries
            if e.artifact_type is not None or e.kind != "file"
        ],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return EXIT_OK


def cmd_admit(args: argparse.Namespace) -> int:
    base = _resolve_baseline(args.baseline)
    enumeration = enumerate_bundle(args.root)
    admission = admit_bundle_full(
        base,
        enumeration=enumeration,
        allow_rewrite=not args.no_rewrite,
        baseline_name=args.baseline,
    )
    payload = {
        "verdict": admission.verdict.value,
        "baseline": args.baseline,
        "baseline_digest": base.digest(),
        "bundle_digest": enumeration.digest,
        "must_authority": admission.must_authority.to_dict(),
        "must_within_baseline": le(admission.must_authority, base),
        "gated_authority": admission.gated.authority.to_dict(),
        "reasons": list(admission.reasons),
        "structural_issues": list(admission.structural_issues),
        "parse_failures": list(admission.parse_failures),
        "schema_rejects": list(admission.schema_rejects),
        "ambiguous": list(admission.ambiguous),
        "widening": list(admission.widening),
        "artifacts": [list(item) for item in admission.artifact_summary],
    }

    key = _key_from_args(args)
    if key is not None and admission.verdict is not Verdict.REJECT:
        admitted_at = _now_iso(args.now)
        expires_at = ""
        if args.expires_hours:
            from .attest.verify import parse_iso

            start = parse_iso(admitted_at) or datetime.now(timezone.utc)
            expires_at = (start + timedelta(hours=args.expires_hours)).isoformat(timespec="seconds")
        record = admission_record(
            admission,
            baseline=base,
            admitted_at=admitted_at,
            expires_at=expires_at,
            baseline_name=args.baseline,
        )
        from .attest.manifest import sign_record

        signature = sign_record(record, key)
        payload["record"] = record.to_dict(signature_hex=signature, signature_scheme="hmac-sha256")
        if args.manifest:
            Path(args.manifest).write_text(
                json.dumps(payload["record"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
            payload["manifest_path"] = str(args.manifest)

    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return _verdict_exit(admission.verdict)


def cmd_verify(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    record = AdmissionRecord.from_dict(data)
    signature = str(data.get("signature", ""))
    base = _resolve_baseline(args.baseline)
    enumeration = enumerate_bundle(args.root)

    checks: dict[str, bool] = {}
    if args.pubkey_hex:
        checks["signature"] = verify_signature_ed25519(record, signature, bytes.fromhex(args.pubkey_hex))
    else:
        key = _key_from_args(args)
        if key is None:
            print("verify needs --key-hex / --key-file (HMAC) or --pubkey-hex (Ed25519)", file=sys.stderr)
            return EXIT_ERROR
        checks["signature"] = verify_signature(record, signature, key)
    checks["expiry"] = check_expiry(record, args.now or None)
    checks["bundle_digest"] = enumeration.digest == record.bundle_digest
    checks["no_structural_issues"] = not enumeration.issues
    if record.artifacts:
        loaded = {e.path: (e.sha256 or "") for e in enumeration.entries if e.kind != "symlink"}
        checks["artifacts"] = loaded == {a.path: a.sha256 for a in record.artifacts}
    checks["cap_within_baseline"] = le(record.cap, base)
    checks["baseline_digest"] = record.baseline_digest == base.digest()

    ok = all(checks.values())
    payload = {
        "verified": ok,
        "checks": checks,
        "verdict": record.verdict,
        "cap": record.cap.to_dict(),
        "expires_at": record.expires_at,
        "bundle_digest": record.bundle_digest,
        "issues": list(enumeration.issues),
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return EXIT_OK if ok else EXIT_REJECT


def cmd_explain(args: argparse.Namespace) -> int:
    base = _resolve_baseline(args.baseline)
    enumeration = enumerate_bundle(args.root)
    admission = admit_bundle_full(base, enumeration=enumeration, baseline_name=args.baseline)
    artifacts = []
    for entry in enumeration.artifacts():
        if args.artifact and entry.path != args.artifact:
            continue
        parsed = must_parse_artifact(entry.artifact_type or "", entry.data or b"")
        readings = []
        for document in parsed.distinct_documents:
            try:
                layer = project_artifact(entry.artifact_type or "", document, source_role=entry.source_role)
            except Exception as exc:  # pragma: no cover - defensive
                readings.append({"error": str(exc)})
                continue
            gated = effective_authority(base, layer, trust="repo")
            ungated = effective_authority(base, layer, trust="unguarded")
            readings.append(
                {
                    "gated": [d.__dict__ for d in gated.decisions],
                    "unguarded": [d.__dict__ for d in ungated.decisions],
                    "gated_authority": gated.authority.to_dict(),
                    "unguarded_authority": ungated.authority.to_dict(),
                    "unguarded_within_baseline": le(ungated.authority, base),
                }
            )
        artifacts.append(
            {
                "path": entry.path,
                "artifact_type": entry.artifact_type,
                "ok": parsed.ok,
                "ambiguous": parsed.ambiguous,
                "distinct_documents": len(parsed.distinct_documents),
                "errors": list(parsed.errors),
                "readings": readings,
            }
        )
    payload = {
        "verdict": admission.verdict.value,
        "reasons": list(admission.reasons),
        "baseline": args.baseline,
        "must_within_baseline": le(admission.must_authority, base),
        "artifacts": artifacts,
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return _verdict_exit(admission.verdict)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="narrowgate",
        description="Narrowing-only configuration trust contract for AI coding agents.",
    )
    parser.add_argument("--version", action="version", version=f"narrowgate {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="closed-world enumeration of a repository bundle")
    scan.add_argument("root")
    scan.set_defaults(func=cmd_scan)

    admit = sub.add_parser("admit", help="Admit / Rewrite / Reject a repository bundle")
    admit.add_argument("root")
    admit.add_argument("--baseline", default="moderate", choices=list(BASELINE_NAMES))
    admit.add_argument("--no-rewrite", action="store_true", help="reject any widening (no rewrite)")
    admit.add_argument("--key-hex", default="")
    admit.add_argument("--key-file", default="")
    admit.add_argument("--manifest", default="", help="write the signed admission record here")
    admit.add_argument("--expires-hours", type=float, default=0.0)
    admit.add_argument("--now", default="")
    admit.set_defaults(func=cmd_admit)

    verify = sub.add_parser("verify", help="re-verify a signed admission record against bundle bytes")
    verify.add_argument("manifest")
    verify.add_argument("root")
    verify.add_argument("--baseline", default="moderate", choices=list(BASELINE_NAMES))
    verify.add_argument("--key-hex", default="")
    verify.add_argument("--key-file", default="")
    verify.add_argument("--pubkey-hex", default="")
    verify.add_argument("--now", default="")
    verify.set_defaults(func=cmd_verify)

    explain = sub.add_parser("explain", help="per-artifact decisions and authority readings")
    explain.add_argument("root")
    explain.add_argument("--baseline", default="moderate", choices=list(BASELINE_NAMES))
    explain.add_argument("--artifact", default="")
    explain.set_defaults(func=cmd_explain)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK
    return int(args.func(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
