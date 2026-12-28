"""One adapter per scanner. All run detection-only and offline; secret values never leave memory unhashed."""
import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace

BIN = pathlib.Path(__file__).parent / "bin"


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    value_id: str


@dataclass
class Run:
    findings: list
    seconds: float
    exit_code: int


def value_id(value):
    return hashlib.sha256(value.strip().encode("utf8", "replace")).hexdigest()[:12]


def _execute(command, cwd=None):
    started = time.perf_counter()
    done = subprocess.run([str(c) for c in command], capture_output=True, cwd=cwd)
    return done, time.perf_counter() - started


def _check(name, done, allowed):
    if done.returncode not in allowed:
        raise RuntimeError(f"{name} exited {done.returncode}: {done.stderr[-600:].decode('utf8', 'replace')}")


def gitleaks(target, mode, report, base=None):
    command = [BIN / "gitleaks", "dir" if mode == "dir" else "git", target, "--no-banner", "-f", "json", "-r", report]
    if base:
        command.append(f"--log-opts={base}..HEAD")
    done, seconds = _execute(command)
    _check("gitleaks", done, (0, 1))
    rows = json.loads(report.read_text() or "[]") or []
    return Run([Finding(r["RuleID"], r["File"], r["StartLine"], value_id(r["Secret"])) for r in rows],
               seconds, done.returncode)


def betterleaks(target, mode, report, base=None, extra=()):
    command = [BIN / "betterleaks", "fs" if mode == "dir" else "git", target, "--no-banner", "-s", "-o", report, *extra]
    if base:
        command += ["--revision", f"{base}..HEAD"]
    done, seconds = _execute(command)
    _check("betterleaks", done, (0, 1))
    rows = json.loads(report.read_text())["findings"] or []
    return Run([Finding(r["rule_id"], r["location"]["path"], r["location"]["start_line"], value_id(r["match"]["value"]))
                for r in rows], seconds, done.returncode)


def betterleaks_medium(target, mode, report, base=None):
    return betterleaks(target, mode, report, base, ("--confidence", "medium"))


def trufflehog(target, mode, report, base=None):
    command = [BIN / "trufflehog", "--no-verification", "--no-update", "--json", "--fail",
               "--results=verified,unknown,unverified"]
    if mode == "dir":
        command += ["filesystem", target]
    else:
        command += ["git", f"file://{target}"]
        if base:
            command += ["--since-commit", base, "--branch", "HEAD"]
    done, seconds = _execute(command)
    _check("trufflehog", done, (0, 183))
    findings = []
    for line in done.stdout.splitlines():
        row = json.loads(line)
        if "DetectorName" not in row:
            continue
        where = next(iter(row["SourceMetadata"]["Data"].values()))
        findings.append(Finding(row["DetectorName"], where["file"], where.get("line", 0), value_id(row["Raw"])))
    return Run(findings, seconds, done.returncode)


def kingfisher(target, mode, report, base=None, extra=()):
    command = [BIN / "kingfisher", "scan", target, "--no-validate", "--no-update-check", "-f", "json", "-o", report,
               "--git-history", "none" if mode == "dir" else "full", *extra]
    if mode == "dir":
        command.append("--no-dedup")
    if base:
        command += ["--since-commit", base, "--branch", "HEAD"]
    done, seconds = _execute(command)
    _check("kingfisher", done, (0, 200, 205))
    rows = json.loads(report.read_text())["findings"] or []
    return Run([Finding(r["rule"]["id"], r["finding"]["path"], r["finding"]["line"], value_id(r["finding"]["snippet"]))
                for r in rows], seconds, done.returncode)


def kingfisher_low(target, mode, report, base=None):
    return kingfisher(target, mode, report, base, ("--confidence", "low"))


SCANNERS = {
    "gitleaks": gitleaks,
    "betterleaks": betterleaks,
    "betterleaks (medium+)": betterleaks_medium,
    "trufflehog": trufflehog,
    "kingfisher": kingfisher,
    "kingfisher (low+)": kingfisher_low,
}


def scan(name, target, mode, base=None):
    root = pathlib.Path(os.path.realpath(target))
    with tempfile.TemporaryDirectory() as folder:
        run = SCANNERS[name](root, mode, pathlib.Path(folder) / "report.json", base)
    run.findings = [replace(f, path=f.path.removeprefix(f"{root}/")) for f in run.findings]
    return run
