#!/usr/bin/env python3
"""Compare secret scanners on any Git repository.

  bench.py repo   <repo>   seeded recall and noise, PR gate, unique findings and timing on that repository
  bench.py corpus          recall and precision on CredData (hand-labelled lines from public repositories)

The target is never modified: everything runs on a clone in a temporary folder, offline, with no value printed.
"""
import collections
import csv
import json
import os
import pathlib
import random
import statistics
import subprocess
import sys
import tempfile

import plants
from scanners import SCANNERS, scan

ROOT = pathlib.Path(__file__).parent
RESULTS = ROOT / "results"
TEXT_FORMATS = {".xml", ".json", ".yml", ".yaml", ".md", ".txt", ".properties", ".lock", ".svg", ".csv", ".html", ".css"}
ROUNDS = 5


def git(repo, *args):
    identity = ["-c", "user.name=bench", "-c", "user.email=bench@localhost", "-c", "core.hooksPath=/dev/null",
                "-c", "commit.gpgsign=false"]
    return subprocess.run(["git", "-C", str(repo), *identity, *args], check=True, capture_output=True).stdout.decode()


def percent(part, whole):
    return round(100 * part / whole, 1) if whole else None


def main_extension(repo):
    names = git(repo, "ls-files").splitlines()
    counts = collections.Counter(pathlib.Path(n).suffix for n in names)
    for extension, _ in counts.most_common():
        if extension and extension not in TEXT_FORMATS and subprocess.run(
                ["git", "-C", str(repo), "grep", "-qI", "-e", "", "--", f"*{extension}"]).returncode == 0:
            return extension
    return ".py"


def seeded(repo):
    """Commit the plants, delete them in the next commit, and scan the history as a real leak would need."""
    base = git(repo, "rev-parse", "HEAD").strip()
    labels = {}
    for path, content, group, kind, context in plants.files(main_extension(repo)):
        target = repo / path
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(content)
        labels[path] = (group, kind, context)
    git(repo, "add", "-f", "bench_plants")
    git(repo, "commit", "-qm", "add settings")
    git(repo, "rm", "-rq", "bench_plants")
    git(repo, "commit", "-qm", "remove settings")

    report = {}
    hits_by_scanner = {}
    for name in SCANNERS:
        run = scan(name, repo, "git", base)
        hits = {f.path for f in run.findings if f.path in labels}
        hits_by_scanner[name] = hits
        report[name] = {group: summarise(labels, hits, group) for group in ("provider", "generic", "binary", "decoy")}
        report[name]["exit_code_blocks"] = run.exit_code != 0
        report[name]["missed"] = dict(collections.Counter(
            labels[p][1] for p in labels if p not in hits and labels[p][0] != "decoy"))
        report[name]["missed_contexts"] = dict(collections.Counter(
            labels[p][2] for p in labels if p not in hits and labels[p][0] in ("provider", "generic")))
        report[name]["false_alarms"] = dict(collections.Counter(labels[p][1] for p in hits if labels[p][0] == "decoy"))
    real = {p for p in labels if labels[p][0] in ("provider", "generic")}
    decoys = {p for p in labels if labels[p][0] == "decoy"}
    git(repo, "reset", "-q", "--hard", base)
    return {"cases": dict(collections.Counter(v[0] for v in labels.values())), "scanners": report,
            "pairs": pairs(hits_by_scanner, real, decoys)}


def summarise(labels, hits, group):
    members = {p for p in labels if labels[p][0] == group}
    return {"found": len(members & hits), "of": len(members), "percent": percent(len(members & hits), len(members))}


def pairs(hits, real, noise):
    names = list(hits)
    table = {}
    for i, first in enumerate(names):
        for second in names[i + 1:]:
            if first.split(" ")[0] != second.split(" ")[0]:
                union = hits[first] | hits[second]
                table[f"{first} + {second}"] = {"recall": percent(len(union & real), len(real)),
                                                "false_alarms": len(union & noise)}
    return table


def native(repo):
    """What each scanner says about the repository as it is, one entry per distinct value, for a person to judge."""
    report = {}
    for name in SCANNERS:
        distinct = {}
        run = scan(name, repo, "git")
        for finding in run.findings:
            entry = distinct.setdefault(finding.value_id, {"rule": finding.rule, "where": f"{finding.path}:{finding.line}",
                                                           "times": 0})
            entry["times"] += 1
        report[name] = {"raw": len(run.findings), "distinct": distinct}
    return report


def timing(repo):
    """Interleaved rounds after one warm-up, so caches and drift affect every scanner alike."""
    log = git(repo, "rev-list", "--first-parent", "-n", "11", "HEAD").split()
    modes = {"full history": None, "last 10 commits": log[-1]}
    report = {}
    for label, base in modes.items():
        seconds = collections.defaultdict(list)
        for number in range(ROUNDS + 1):
            for name in SCANNERS:
                elapsed = scan(name, repo, "git", base).seconds
                if number:
                    seconds[name].append(elapsed)
        report[label] = {n: {"median": round(statistics.median(s), 2), "min": round(min(s), 2), "max": round(max(s), 2)}
                         for n, s in seconds.items()}
    return report


def corpus():
    """Score by labelled line. A finding on an unlabelled line counts as noise in the strict precision only."""
    data = pathlib.Path(os.path.realpath(ROOT / "corpora" / "labelled"))
    truth, other, neutral, category = {}, set(), set(), {}
    present = {str(p.relative_to(data)) for p in data.rglob("*") if p.is_file()}
    for meta in (ROOT / "corpora" / "CredData" / "meta").glob("*.csv"):
        for row in csv.DictReader(open(meta)):
            path = row["FilePath"].removeprefix("data/")
            if path not in present:
                continue
            lines = range(int(row["LineStart"]), int(row["LineEnd"]) + 1)
            if row["GroundTruth"] == "T" and not is_secret(row["Category"]):
                neutral.update((path, line) for line in lines)
            elif row["GroundTruth"] == "T":
                case = (path, lines[0])
                category[case] = row["Category"]
                for line in lines:
                    truth[(path, line)] = case
            else:
                other.update((path, line) for line in lines)
    other -= truth.keys() | neutral
    cases = set(truth.values())
    report, hits_by_scanner, noise_by_scanner = {}, {}, {}
    for name in SCANNERS:
        run = scan(name, data, "dir")
        spots = {(f.path, f.line) for f in run.findings}
        spots = {s for s in spots if s[0].split("/")[-1].upper()[:5] not in ("LICEN", "COPYI")}
        spots -= neutral - truth.keys()
        hits = {truth[s] for s in spots if s in truth}
        labelled_noise = spots & other
        unlabelled = spots - truth.keys() - other
        shaped = {c for c in cases if is_shaped(category[c])}
        report[name] = {
            "recall": percent(len(hits), len(cases)),
            "recall_provider_or_key": percent(len(hits & shaped), len(shaped)),
            "recall_generic": percent(len(hits - shaped), len(cases - shaped)),
            "precision_labelled": percent(len(hits), len(hits) + len(labelled_noise)),
            "precision_strict": percent(len(hits), len(hits) + len(labelled_noise) + len(unlabelled)),
            "by_repository": by_repository(hits, cases, labelled_noise | unlabelled),
            "found": len(hits), "labelled_noise": len(labelled_noise), "unlabelled": len(unlabelled),
            "seconds": round(run.seconds, 1),
            "line_offset_check": {o: len({truth[(p, l + o)] for p, l in spots if (p, l + o) in truth}) for o in (-1, 0, 1)}}
        hits_by_scanner[name], noise_by_scanner[name] = hits, labelled_noise | unlabelled
    combined = {}
    names = list(SCANNERS)
    for i, first in enumerate(names):
        for second in names[i + 1:]:
            if first.split(" ")[0] != second.split(" ")[0]:
                combined[f"{first} + {second}"] = by_repository(hits_by_scanner[first] | hits_by_scanner[second], cases,
                                                               noise_by_scanner[first] | noise_by_scanner[second])
    return {"true_cases": len(cases), "provider_or_key_cases": len(shaped), "labelled_false_lines": len(other),
            "files": len(present), "scanners": report, "pairs": combined}


# Labels that name an identifier or a setting, not something an attacker can use. Neither a hit nor noise.
NOT_SECRET = {"UUID", "Nonce", "Salt", "AWS S3 Bucket", "AWS Identifier", "Firebase Domain", "Certificate", "Other",
              "Tencent WeChat API App ID", "CURL Options", "IPv4", "IPv6"}
# CredData scrambles private keys, so 9 in 10 no longer parse and scanners that check them are right to stay silent.
SCRAMBLED = {"PEM Private Key", "BASE64 Private Key", "PuTTY Private Key"}
FREE_FORM = {"Password", "Secret", "Token", "Key", "API", "Auth", "Credential", "URL Credentials", "SQL Password",
             "CMD Password", "CMD Secret", "CMD Token", "CMD ConvertTo-SecureString", "Basic Authorization",
             "Bearer Authorization", "NTLM Token", "OTP / 2FA Secret"}


def is_secret(category):
    parts = set(category.split(":"))
    return bool(parts - NOT_SECRET) and not parts & SCRAMBLED


def by_repository(hits, cases, noise):
    """Average over repositories with a 95% bootstrap interval, because one repository holds 4 in 10 labels."""
    tally = collections.defaultdict(lambda: [0, 0, 0])
    for column, group in enumerate((hits, cases, noise)):
        for path, _ in group:
            tally[path.split("/")[0]][column] += 1
    recalls = [found / total for found, total, _ in tally.values() if total]
    precisions = [found / (found + false) for found, _, false in tally.values() if found + false]
    return {"recall": interval(recalls), "precision": interval(precisions), "repositories": len(recalls)}


def interval(values):
    draw = random.Random(7)
    means = sorted(statistics.fmean(draw.choices(values, k=len(values))) for _ in range(1000))
    return {"mean": round(100 * statistics.fmean(values), 1), "low": round(100 * means[25], 1), "high": round(100 * means[974], 1)}


def is_shaped(category):
    return bool(set(category.split(":")) - NOT_SECRET - FREE_FORM)


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("repo", "corpus") or (sys.argv[1] == "repo" and len(sys.argv) != 3):
        sys.exit(__doc__)
    RESULTS.mkdir(exist_ok=True)
    if sys.argv[1] == "corpus":
        output, result = RESULTS / "corpus.json", corpus()
    else:
        source = pathlib.Path(sys.argv[2]).resolve()
        with tempfile.TemporaryDirectory() as folder:
            repo = pathlib.Path(os.path.realpath(folder)) / "target"
            subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(source), str(repo)], check=True)
            result = {"native": native(repo), "timing": timing(repo), "seeded": seeded(repo)}
        output = RESULTS / f"{source.name}.json"
    output.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    print("saved", output)


if __name__ == "__main__":
    main()
