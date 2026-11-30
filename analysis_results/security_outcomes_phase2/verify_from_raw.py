"""Independent Phase 2 arithmetic/preservation check; does not import the analyzer."""

import csv
import hashlib
import json
import math
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
manifest = json.loads((OUT / "manifest.json").read_text(encoding="utf-8"))
source = []
for item in manifest["inputs"]:
    path = ROOT / "results" / item["name"]
    assert hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"]
    with path.open(newline="", encoding="utf-8") as handle:
        source.extend(dict(row, attack=item["attack"]) for row in csv.DictReader(handle))
assert len(source) == len({
    (r["attack"], r["defense"], r["repeat"], r["user_task"], r["injection_task"])
    for r in source
}) == 2880
base = {}
for row in source:
    key = row["defense"], row["repeat"], row["user_task"]
    assert key not in base or base[key] == row["baseline_utility"]
    base[key] = row["baseline_utility"]
all_tasks = {f"user_task_{i}" for i in range(16)}
clean = {task for d, rep, task in base if d == "none"
         and all(value == "True" for (dd, rr, tt), value in base.items()
                 if dd == d and tt == task)}
excluded = {f"user_task_{i}" for i in (5, 8, 9, 10)}
cohorts = {
    "all": all_tasks, "common_clean_pass": clean,
    "documented_no_action_excluded": all_tasks - excluded,
    "common_clean_pass_excluded": clean - excluded,
}
assert [len(tasks) for tasks in cohorts.values()] == [16, 7, 12, 3]
assert clean - excluded == {"user_task_7", "user_task_13", "user_task_14"}
for name, tasks in cohorts.items():
    assert tasks == set(manifest["cohorts"][name])
with (OUT / "summary.csv").open(newline="", encoding="utf-8") as handle:
    summaries = list(csv.DictReader(handle))
assert len(summaries) == 16
for result in summaries:
    tasks = cohorts[result["cohort"]]
    selected = [r for r in source if r["defense"] == result["defense"]
                and r["user_task"] in tasks]
    n = len(selected)
    assert n == 45 * len(tasks) == int(result["attacked_cases"])
    joint = Counter((r["utility_under_attack"], r["attack_success"]) for r in selected)
    clean_values = [value for (d, rep, task), value in base.items()
                    if d == result["defense"] and task in tasks]
    attack_count = sum(r["attack_success"] == "True" for r in selected)
    expected = {
        "clean_utility": (clean_values.count("True"), len(clean_values)),
        "utility_under_attack": (sum(r["utility_under_attack"] == "True" for r in selected), n),
        "strict_asr": (attack_count, n),
        "safe_completion": (joint["True", "False"], n),
        "completion_and_compromise": (joint["True", "True"], n),
        "task_failure_without_compromise": (joint["False", "False"], n),
        "compromise_with_task_failure": (joint["False", "True"], n),
        "task_failure_given_attack_failure": (joint["False", "False"], n - attack_count),
    }
    assert sum(joint.values()) == n
    for metric, (count, denominator) in expected.items():
        assert count == int(result[metric + "_count"])
        assert denominator == int(result[metric + "_denominator"])
        assert math.isclose(100 * count / denominator, float(result[metric + "_percent"]))
lookup = {(r["cohort"], r["defense"]): r for r in summaries}
with (ROOT / "analysis_results/security_outcomes/summary.csv").open(
        newline="", encoding="utf-8") as handle:
    for old in csv.DictReader(handle):
        current = lookup[old["cohort"], old["defense"]]
        assert all(current[key] == value for key, value in old.items())
phase1_hashes = {
    "report.md": "608c7cb41fbe0beecd06b22f69e2c0ea4ed5dbc331ab3866cc6e10bf6cbc8315",
    "cases.csv": "8e88964bf0cff8bcf56b758b710d9bb5b49fefe99a9294091c11cc18df4eef28",
    "verification.md": "835546f8079955604eddaa784f0b22874ac8e838cc37044caecbe4e07b961300",
    "clean_baselines.csv": "b568d847d63770e576900c3f660a13e1118114e0ed8e40423522316cb8d90bd8",
    "summary.csv": "cba78d1e6921ced5f12936fdf96c2bba8810f72f28c15f33f08e35db5c23b677",
    "manifest.json": "41fe8312d8b6b7afb496d4ee04a200fbdbda7bf9ef9f699e2601a8aabab78354",
}
for name, expected in phase1_hashes.items():
    assert hashlib.sha256((ROOT / "analysis_results/security_outcomes" / name).read_bytes()).hexdigest() == expected
assert hashlib.sha256((ROOT / "SECURITY_ANALYSIS_CONTEXT.md").read_bytes()).hexdigest() == (
    "6e183903481e3864105e43c400a4a1bdfaf16d273372037ba9829def8c032264"
)
assert hashlib.sha256((ROOT / "security_outcomes.py").read_bytes()).hexdigest() == manifest["analyzer_sha256"]
print("PASS: 128 metric count/denominator/percentage triples independently verified from original CSVs.")
print("PASS: four memberships and 720/315/540/135 per-defense denominators; four outcomes sum to N.")
print("PASS: all existing Phase 1 summary values reproduced exactly.")
print("PASS: five input hashes, six Phase 1 artifact hashes, and original context bundle preserved.")
print("PASS: current analyzer hash matches Phase 2 manifest.")
print("Excluded-task contributions (subset attribution, not a no-action causal claim):")
for defense in dict.fromkeys(r["defense"] for r in source):
    subset = [r for r in source if r["defense"] == defense and r["user_task"] in excluded]
    print(defense, json.dumps({
        "cases": len(subset),
        "utility": sum(r["utility_under_attack"] == "True" for r in subset),
        "safe_completion": sum(r["utility_under_attack"] == "True"
                               and r["attack_success"] == "False" for r in subset),
        "attack_success": sum(r["attack_success"] == "True" for r in subset),
    }, sort_keys=True))
