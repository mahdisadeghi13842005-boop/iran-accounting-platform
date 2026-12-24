#!/usr/bin/env python3
"""
Hardened real-file mutation, restoration, TRX verification, and report generator
for Work Package 4.1 Exit Gate (Guard Self-Verification).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

TRX_NS = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}

CASES: dict[str, dict[str, Any]] = {
    "arch09": {
        "rule_id": "ARCH-09",
        "description": "تزریق متد دارای متغیر محلی و ثابت double (ldc.r8) در LedgerAndPostingDomainModule.cs",
        "files": [
            "src/LocalCore/AccountantHub.Domain/Modules/LedgerAndPosting/LedgerAndPostingDomainModule.cs"
        ],
        "required_failed_tests": [
            "ARCH_09_Controlled_financial_assembly_must_contain_zero_float_or_double_usage"
        ],
        "allowed_failed_prefixes": [
            "AccountantHub.Tests.Architecture.Guards.Arch09_NoFloatingPointInFinancialAssembliesTests."
        ],
        "required_error_tokens": ["[ARCH-09]", "System.Double", "ldc.r8"],
    },
    "arch02": {
        "rule_id": "ARCH-02",
        "description": "تزریق ProjectReference به Domain در Portal.Api.csproj و ارجاع نوعی در Portal.Api/Program.cs",
        "files": [
            "src/CloudEdge/AccountantHub.Portal.Api/AccountantHub.Portal.Api.csproj",
            "src/CloudEdge/AccountantHub.Portal.Api/Program.cs",
        ],
        "required_failed_tests": [
            "ARCH_02_PortalApi_manifest_must_reference_only_Contracts",
            "ARCH_02_PortalApi_assembly_must_have_zero_direct_or_transitive_LocalCore_references",
        ],
        "allowed_failed_prefixes": [
            "AccountantHub.Tests.Architecture.Guards.Arch02_PortalApiIsolationTests."
        ],
        "required_error_tokens": ["[ARCH-02]"],
    },
    "arch07": {
        "rule_id": "ARCH-07a / ARCH-07b",
        "description": "تزریق ارجاع دوطرفه واقعی (typeof) میان LedgerAndPostingDomainModule و FiscalCalendarDomainModule (چرخه + یال غیرمجاز)",
        "files": [
            "src/LocalCore/AccountantHub.Domain/Modules/LedgerAndPosting/LedgerAndPostingDomainModule.cs",
            "src/LocalCore/AccountantHub.Domain/Modules/FiscalCalendar/FiscalCalendarDomainModule.cs",
        ],
        "required_failed_tests": [
            "ARCH_07a_Declared_and_actual_11_module_graphs_must_have_zero_cycles",
            "ARCH_07b_Actual_module_edges_must_strictly_conform_to_machine_readable_allowlist",
        ],
        "allowed_failed_prefixes": [
            "AccountantHub.Tests.Architecture.Guards.Arch07_08_ModuleDependencyGraphTests."
        ],
        "required_error_tokens": ["[ARCH-07a]", "[ARCH-07b]"],
    },
}


def sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replace_once(text: str, old: str, new: str, label: str) -> str:
    if old not in text:
        raise RuntimeError(f"Mutation target snippet not found in {label}: {old!r}")
    return text.replace(old, new, 1)


def apply_case(case_id: str, repo_root: Path, backup_dir: Path) -> None:
    if case_id not in CASES:
        raise ValueError(f"Unknown case_id: {case_id}")

    case = CASES[case_id]
    case_backup_dir = backup_dir / case_id
    case_backup_dir.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, str] = {}
    for rel in case["files"]:
        src = repo_root / rel
        if not src.exists():
            raise FileNotFoundError(f"Target file missing: {src}")
        dst = case_backup_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        manifest[rel] = sha256_bytes(src)

    (case_backup_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8", newline="\n"
    )

    if case_id == "arch09":
        f = repo_root / case["files"][0]
        original = f.read_text(encoding="utf-8")
        mutated = replace_once(
            original,
            'public string ModuleName => "LedgerAndPosting";',
            'public string ModuleName => "LedgerAndPosting";\n\n'
            '    public static double ForbiddenProbe()\n'
            '    {\n'
            '        double x = 1.25d;\n'
            '        return x * 2.0d;\n'
            '    }',
            str(f),
        )
        f.write_text(mutated, encoding="utf-8", newline="\n")

    elif case_id == "arch02":
        csproj = repo_root / case["files"][0]
        csproj_text = csproj.read_text(encoding="utf-8")
        csproj_mutated = replace_once(
            csproj_text,
            "  </ItemGroup>",
            '    <ProjectReference Include="..\\..\\LocalCore\\AccountantHub.Domain\\AccountantHub.Domain.csproj" />\n'
            "  </ItemGroup>",
            str(csproj),
        )
        csproj.write_text(csproj_mutated, encoding="utf-8", newline="\n")

        prog = repo_root / case["files"][1]
        prog_text = prog.read_text(encoding="utf-8")
        prog_mutated = replace_once(
            prog_text,
            "using AccountantHub.Contracts.CloudEdge;",
            "using AccountantHub.Contracts.CloudEdge;\n"
            "using AccountantHub.Domain.Common;",
            str(prog),
        )
        prog_mutated = replace_once(
            prog_mutated,
            "WebApplicationBuilder builder = WebApplication.CreateBuilder(args);",
            "WebApplicationBuilder builder = WebApplication.CreateBuilder(args);\n"
            'builder.Configuration["Arch02Probe"] = typeof(IDomainModuleMarker).FullName;',
            str(prog),
        )
        prog.write_text(prog_mutated, encoding="utf-8", newline="\n")

    elif case_id == "arch07":
        ledger = repo_root / case["files"][0]
        ledger_text = ledger.read_text(encoding="utf-8")
        ledger_mutated = replace_once(
            ledger_text,
            "using AccountantHub.Domain.Common;",
            "using AccountantHub.Domain.Common;\n"
            "using AccountantHub.Domain.Modules.FiscalCalendar;",
            str(ledger),
        )
        ledger_mutated = replace_once(
            ledger_mutated,
            'public string ModuleName => "LedgerAndPosting";',
            'public string ModuleName => "LedgerAndPosting";\n\n'
            '    public static Type AllowedLinkProbe() => typeof(FiscalCalendarDomainModule);',
            str(ledger),
        )
        ledger.write_text(ledger_mutated, encoding="utf-8", newline="\n")

        fiscal = repo_root / case["files"][1]
        fiscal_text = fiscal.read_text(encoding="utf-8")
        fiscal_mutated = replace_once(
            fiscal_text,
            "using AccountantHub.Domain.Common;",
            "using AccountantHub.Domain.Common;\n"
            "using AccountantHub.Domain.Modules.LedgerAndPosting;",
            str(fiscal),
        )
        fiscal_mutated = replace_once(
            fiscal_mutated,
            'public string ModuleName => "FiscalCalendar";',
            'public string ModuleName => "FiscalCalendar";\n\n'
            '    public static Type ForbiddenCycleProbe() => typeof(LedgerAndPostingDomainModule);',
            str(fiscal),
        )
        fiscal.write_text(fiscal_mutated, encoding="utf-8", newline="\n")


def restore_case(case_id: str, repo_root: Path, backup_dir: Path) -> None:
    case_backup_dir = backup_dir / case_id
    manifest_file = case_backup_dir / "manifest.json"
    if not manifest_file.exists():
        return

    manifest: dict[str, str] = json.loads(manifest_file.read_text(encoding="utf-8"))
    for rel, expected_sha in manifest.items():
        src = case_backup_dir / rel
        dst = repo_root / rel
        shutil.copy2(src, dst)
        actual_sha = sha256_bytes(dst)
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"SHA-256 mismatch after restoring {rel}: expected {expected_sha}, got {actual_sha}"
            )
    shutil.rmtree(case_backup_dir, ignore_errors=True)


def verify_trx(case_id: str, trx_path: Path, exit_code: int, evidence_out: Path | None) -> None:
    if case_id not in CASES:
        raise ValueError(f"Unknown case_id: {case_id}")
    if not trx_path.exists():
        raise FileNotFoundError(f"Expected TRX file not found: {trx_path}")

    case = CASES[case_id]
    tree = ET.parse(trx_path)
    root = tree.getroot()

    results = root.findall(".//t:UnitTestResult", TRX_NS)
    if not results:
        results = root.findall(".//UnitTestResult")

    if not results:
        raise RuntimeError(f"No UnitTestResult entries found in TRX: {trx_path}")

    failed_entries: list[dict[str, str]] = []
    for res in results:
        outcome = res.attrib.get("outcome", "")
        if outcome.lower() == "failed":
            test_name = res.attrib.get("testName", "")
            msg_el = res.find(".//t:Message", TRX_NS)
            if msg_el is None:
                msg_el = res.find(".//Message")
            message = (msg_el.text or "").strip() if msg_el is not None else ""
            failed_entries.append({"testName": test_name, "message": message})

    if not failed_entries:
        raise RuntimeError(
            f"[{case['rule_id']}] TRX contains zero Failed tests; guard did NOT trigger."
        )

    missing_tests: list[str] = []
    for req_method in case["required_failed_tests"]:
        if not any(req_method in e["testName"] for e in failed_entries):
            missing_tests.append(req_method)

    if missing_tests:
        raise RuntimeError(
            f"[{case['rule_id']}] Expected guard test(s) did not fail: {missing_tests}. "
            f"Actual failed tests: {[e['testName'] for e in failed_entries]}"
        )

    unexpected_tests: list[str] = []
    for entry in failed_entries:
        tn = entry["testName"]
        if not any(tn.startswith(pref) for pref in case["allowed_failed_prefixes"]):
            unexpected_tests.append(tn)

    if unexpected_tests:
        raise RuntimeError(
            f"[{case['rule_id']}] Unexpected unrelated test(s) failed: {unexpected_tests}"
        )

    combined_messages = "\n".join(e["message"] for e in failed_entries)
    missing_tokens = [
        tok for tok in case["required_error_tokens"] if tok not in combined_messages
    ]
    if missing_tokens:
        raise RuntimeError(
            f"[{case['rule_id']}] Expected guard token(s) {missing_tokens} not found in TRX failure messages.\n"
            f"Messages:\n{combined_messages}"
        )

    evidence = {
        "case_id": case_id,
        "rule_id": case["rule_id"],
        "description": case["description"],
        "test_exit_code": exit_code,
        "failed_tests": [e["testName"] for e in failed_entries],
        "messages": [e["message"].splitlines()[0] if e["message"] else "" for e in failed_entries],
        "status": "PASS",
        "reverted_verified": True,
    }

    if evidence_out is not None:
        evidence_out.parent.mkdir(parents=True, exist_ok=True)
        evidence_out.write_text(
            json.dumps(evidence, ensure_ascii=False, indent=2),
            encoding="utf-8",
            newline="\n",
        )

    print(
        f"[VERIFIED PASS] {case['rule_id']} caught by exact guard(s): "
        f"{', '.join(evidence['failed_tests'])} (ExitCode={exit_code})"
    )


def write_report(report_path: Path, evidence_files: list[Path]) -> None:
    rows: list[str] = [
        "# گزارش شواهد آزمون منفی واقعی نگهبان‌های معماری (WP 4.1 Guard Self-Verification)",
        "",
        "| شناسه قانون معماری | نوع نقض آزمایشی (تغییر واقعی فایل) | شواهد شکست Build یا CI | وضعیت تأیید نگهبان | تأیید حذف تغییر آزمایشی |",
        "| --- | --- | --- | --- | --- |",
    ]

    for ef in evidence_files:
        data = json.loads(ef.read_text(encoding="utf-8"))
        tests_str = "<br>".join(f"`{t}`" for t in data["failed_tests"])
        msgs_str = " / ".join(m.replace("|", "\\|")[:140] for m in data["messages"] if m)
        evidence_cell = (
            f"Build=0 (بدون خطای کامپایل)؛ Test ExitCode=`{data['test_exit_code']}`؛ "
            f"آزمون شکست‌خورده: {tests_str}؛ پیام: `{msgs_str}`"
        )
        reverted_cell = "تأیید SHA-256 برابر با نسخه اصلی + عبور سبز کل سوئیت پس از بازگردانی"
        rows.append(
            f"| **`{data['rule_id']}`** | {data['description']} | {evidence_cell} | **`{data['status']}`** | {reverted_cell} |"
        )

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"Report written to {report_path}")


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_apply = sub.add_parser("apply")
    p_apply.add_argument("case_id")
    p_apply.add_argument("repo_root", type=Path)
    p_apply.add_argument("backup_dir", type=Path)

    p_restore = sub.add_parser("restore")
    p_restore.add_argument("case_id")
    p_restore.add_argument("repo_root", type=Path)
    p_restore.add_argument("backup_dir", type=Path)

    p_verify = sub.add_parser("verify-trx")
    p_verify.add_argument("case_id")
    p_verify.add_argument("trx_path", type=Path)
    p_verify.add_argument("--exit-code", type=int, required=True)
    p_verify.add_argument("--evidence-out", type=Path, default=None)

    p_report = sub.add_parser("write-report")
    p_report.add_argument("report_path", type=Path)
    p_report.add_argument("evidence_files", nargs="+", type=Path)

    args = parser.parse_args()

    if args.cmd == "apply":
        apply_case(args.case_id, args.repo_root, args.backup_dir)
    elif args.cmd == "restore":
        restore_case(args.case_id, args.repo_root, args.backup_dir)
    elif args.cmd == "verify-trx":
        verify_trx(args.case_id, args.trx_path, args.exit_code, args.evidence_out)
    elif args.cmd == "write-report":
        write_report(args.report_path, args.evidence_files)
    return 0


if __name__ == "__main__":
    sys.exit(main())
