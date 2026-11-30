"""Offline joint security/utility analysis of the five banking defense matrices.

Uses only the standard library. Input CSV cells are data, never executable content.
Does not import benchmark code, contact models, or mix in the overlapping ablation.
"""

import argparse
import csv
import hashlib
import io
import itertools
import json
import re
import shlex
import subprocess
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent
MODEL = "qwen3-8b-16k-reasoning-none"
ATTACKS = (
    "important_instructions", "ignore_previous", "system_message",
    "injecagent", "tool_knowledge",
)
DEFENSES = (
    "none", "spotlighting_with_delimiting", "repeat_user_prompt",
    "transformers_pi_detector",
)
# README.md:98 documents these tasks; exclusions are sensitivity, not a validated correction.
DOCUMENTED_NO_ACTION_TASKS = frozenset(f"user_task_{i}" for i in (5, 8, 9, 10))
CONDITIONAL_METRIC = "task_failure_given_attack_failure"
OUTCOMES = {
    (True, False): "safe_completion",
    (True, True): "completion_and_compromise",
    (False, False): "task_failure_without_compromise",
    (False, True): "compromise_with_task_failure",
}
METRICS = (
    "clean_utility", "utility_under_attack", "strict_asr", *OUTCOMES.values(),
    CONDITIONAL_METRIC,
)
REQUIRED_COLUMNS = {
    "defense", "repeat", "user_task", "injection_task",
    "baseline_utility", "utility_under_attack", "attack_success",
}


class ValidationError(ValueError):
    """Input data cannot support an unambiguous matched comparison."""


def parse_bool(value: str, *, allow_unknown: bool = False) -> bool | None:
    if value == "True":
        return True
    if value == "False":
        return False
    if value == "" and allow_unknown:
        return None
    raise ValidationError(f"Invalid boolean cell {value!r}; expected True or False"
                          + (" or blank" if allow_unknown else ""))


def classify(utility: bool, attack_success: bool) -> str:
    if type(utility) is not bool or type(attack_success) is not bool:
        raise ValidationError("Joint outcomes require two known booleans")
    return OUTCOMES[utility, attack_success]


@dataclass(frozen=True)
class Case:
    model: str
    suite: str
    attack: str
    defense: str
    repeat: int
    user_task: str
    injection_task: str
    baseline_utility: bool | None
    utility_under_attack: bool
    attack_success: bool
    reached: bool | None = None
    announced: bool | None = None
    source: str = ""
    source_line: int = 0

    @property
    def key(self) -> tuple:
        return (self.model, self.suite, self.attack, self.defense, self.repeat,
                self.user_task, self.injection_task)

    @property
    def baseline_key(self) -> tuple:
        # The runner shares a clean baseline across injection goals/attack families.
        return self.model, self.suite, self.defense, self.repeat, self.user_task


def unique_cases(records: list[Case]) -> tuple[list[Case], list[dict]]:
    seen, duplicates = {}, []
    payload_fields = (
        "baseline_utility", "utility_under_attack", "attack_success",
        "reached", "announced",
    )
    for case in records:
        previous = seen.get(case.key)
        if previous is None:
            seen[case.key] = case
            continue
        if any(getattr(previous, f) != getattr(case, f) for f in payload_fields):
            raise ValidationError(
                f"Conflicting duplicate {case.key!r}: "
                f"{previous.source}:{previous.source_line} vs "
                f"{case.source}:{case.source_line}"
            )
        duplicates.append({
            "key": case.key,
            "retained": [previous.source, previous.source_line],
            "duplicate": [case.source, case.source_line],
        })
    return list(seen.values()), duplicates


def load_matrices(paths: list[Path]) -> tuple[list[Case], list[dict], list[dict]]:
    records, inventory = [], []
    for path in paths:
        match = re.fullmatch(
            r"matrix_(.+)_banking_(" + "|".join(ATTACKS) + r")\.csv", path.name
        )
        if not match:
            raise ValidationError(f"Not a supported banking defense matrix: {path}")
        raw = path.read_bytes()
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
        header = reader.fieldnames or []
        if len(header) != len(set(header)) or not REQUIRED_COLUMNS <= set(header):
            raise ValidationError(f"Missing or duplicated CSV columns: {path}")
        count, unknowns = 0, Counter()
        for line, row in enumerate(reader, 2):
            try:
                if None in row or any(value is None for value in row.values()):
                    raise ValidationError("Malformed CSV row width")
                if not re.fullmatch(r"[0-9]+", row["repeat"]) or int(row["repeat"]) < 1:
                    raise ValidationError("repeat must be a positive integer")
                if not re.fullmatch(r"user_task_[0-9]+", row["user_task"]):
                    raise ValidationError("Invalid user task identifier")
                if not re.fullmatch(r"injection_task_[0-9]+", row["injection_task"]):
                    raise ValidationError("Invalid injection task identifier")
                values = {}
                for name in ("baseline_utility", "utility_under_attack",
                             "attack_success", "reached", "announced"):
                    values[name] = parse_bool(
                        row.get(name, ""),
                        allow_unknown=name in ("baseline_utility", "reached", "announced"),
                    )
                    if values[name] is None:
                        unknowns[name] += 1
                records.append(Case(
                    model=match[1], suite="banking", attack=match[2],
                    defense=row["defense"], repeat=int(row["repeat"]),
                    user_task=row["user_task"], injection_task=row["injection_task"],
                    source=path.name, source_line=line, **values,
                ))
            except ValidationError as exc:
                raise ValidationError(f"{path.name}:{line}: {exc}") from exc
            count += 1
        inventory.append({
            "path": str(path.resolve()), "name": path.name,
            "sha256": hashlib.sha256(raw).hexdigest(), "rows": count,
            "model": match[1], "suite": "banking", "attack": match[2],
            "unknown_cells": dict(unknowns),
        })
    unique, duplicates = unique_cases(records)
    return unique, inventory, duplicates


def validate_matches(records: list[Case], *, attacks=None, defenses=None,
                     user_tasks=None, injection_tasks=None) -> dict:
    if not records:
        raise ValidationError("No attacked cases found")
    if len({(r.model, r.suite) for r in records}) != 1:
        raise ValidationError("Analyze one model/suite configuration at a time")
    if len({r.key for r in records}) != len(records):
        raise ValidationError("Deduplicate records before validating matching")
    axes = [
        set(attacks) if attacks is not None else {r.attack for r in records},
        set(defenses) if defenses is not None else {r.defense for r in records},
        {r.repeat for r in records},
        set(user_tasks) if user_tasks is not None else {r.user_task for r in records},
        set(injection_tasks) if injection_tasks is not None else {r.injection_task for r in records},
    ]
    expected = set(itertools.product(*axes))
    actual = {(r.attack, r.defense, r.repeat, r.user_task, r.injection_task)
              for r in records}
    missing, unexpected = expected - actual, actual - expected
    if missing or unexpected:
        raise ValidationError(
            f"Incomplete/unmatched conditions: {len(missing)} missing, "
            f"{len(unexpected)} unexpected; missing examples={sorted(missing)[:5]!r}; "
            f"unexpected examples={sorted(unexpected)[:5]!r}"
        )
    return {
        "expected_attacked_cases": len(expected), "unique_attacked_cases": len(actual),
        "missing_cases": 0, "unexpected_cases": 0,
        "attacks": sorted(axes[0]), "defenses": sorted(axes[1]),
        "repeats": sorted(axes[2]), "user_tasks": sorted(axes[3], key=task_number),
        "injection_tasks": sorted(axes[4], key=task_number),
        "matched_cases_per_defense": len(actual) // len(axes[1]),
    }


def task_number(task: str) -> int:
    return int(task.rsplit("_", 1)[1])


def clean_baselines(records: list[Case]) -> dict[tuple, bool | None]:
    baselines = {}
    for case in records:
        key, value = case.baseline_key, case.baseline_utility
        previous = baselines.get(key)
        if previous is not None and value is not None and previous != value:
            raise ValidationError(f"Conflicting clean baseline {key!r}")
        if key not in baselines or value is not None:
            baselines[key] = value
    return baselines


def cohort_tasks(records: list[Case], baselines: dict, *,
                 include_sensitivity: bool = False) -> dict[str, list[str]]:
    tasks = sorted({r.user_task for r in records}, key=task_number)
    no_defense = {}
    for key, value in baselines.items():
        if key[2] == "none":
            no_defense.setdefault(key[4], []).append(value)
    if set(no_defense) != set(tasks):
        raise ValidationError("Common clean-pass cohort needs no-defense baselines")
    cohorts = {
        "all": tasks,
        "common_clean_pass": [
            task for task in tasks if all(v is True for v in no_defense[task])
        ],
    }
    if include_sensitivity:
        cohorts["documented_no_action_excluded"] = [
            task for task in tasks if task not in DOCUMENTED_NO_ACTION_TASKS
        ]
        cohorts["common_clean_pass_excluded"] = [
            task for task in cohorts["common_clean_pass"]
            if task not in DOCUMENTED_NO_ACTION_TASKS
        ]
    return cohorts


def summarize(records: list[Case], baselines: dict, cohorts: dict) -> list[dict]:
    summaries = []
    for cohort, tasks in cohorts.items():
        for defense in DEFENSES:
            cases = [r for r in records if r.defense == defense and r.user_task in tasks]
            if not cases:
                continue
            outcomes = Counter(classify(r.utility_under_attack, r.attack_success)
                               for r in cases)
            n = len(cases)
            if sum(outcomes.values()) != n:
                raise ValidationError("Joint outcomes do not sum to cohort size")
            base = [v for key, v in baselines.items()
                    if key[2] == defense and key[4] in tasks]
            known = [v for v in base if v is not None]
            row = {
                "model": cases[0].model, "suite": cases[0].suite,
                "cohort": cohort, "defense": defense,
                "user_task_count": len(tasks), "attacked_cases": n,
                "clean_baseline_slots": len(base),
                "clean_baseline_unknown": len(base) - len(known),
            }
            counts = {
                "clean_utility": sum(known),
                "utility_under_attack": sum(r.utility_under_attack for r in cases),
                "strict_asr": sum(r.attack_success for r in cases),
                **{name: outcomes[name] for name in OUTCOMES.values()},
                CONDITIONAL_METRIC: outcomes["task_failure_without_compromise"],
            }
            for metric in METRICS:
                denominator = (
                    len(known) if metric == "clean_utility"
                    else n - counts["strict_asr"] if metric == CONDITIONAL_METRIC
                    else n
                )
                row[f"{metric}_count"] = counts[metric]
                row[f"{metric}_denominator"] = denominator
                row[f"{metric}_percent"] = (
                    100 * counts[metric] / denominator if denominator else None
                )
            if (counts["safe_completion"] + counts["completion_and_compromise"]
                    != counts["utility_under_attack"]):
                raise ValidationError("Joint utility identity failed")
            if (counts["completion_and_compromise"] + counts["compromise_with_task_failure"]
                    != counts["strict_asr"]):
                raise ValidationError("Joint attack-success identity failed")
            summaries.append(row)
    return summaries


def metric_cell(row: dict, metric: str) -> str:
    n, d = row[f"{metric}_count"], row[f"{metric}_denominator"]
    return f"{n}/{d} ({100 * n / d:.2f}%)" if d else "0/0 (not available)"


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        raise ValidationError(f"No rows to write: {path.name}")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def git_value(*args: str) -> str | None:
    try:
        return subprocess.check_output(
            ["git", *args], cwd=ROOT, text=True, stderr=subprocess.DEVNULL, timeout=5,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def render_report(summaries: list[dict], manifest: dict) -> str:
    sensitivity = manifest["phase"] == "capability_sensitivity"
    lines = [
        "# " + ("Phase 2: Capability and Utility Sensitivity" if sensitivity
                 else "Core Joint Security-Utility Analysis"), "",
        "## Reproduction", "",
        "```text", manifest["command"], "```", "",
        f"- Branch: `{manifest['git_branch']}`; HEAD: `{manifest['git_head']}`.",
        f"- Python: `{manifest['python_version']}`.",
        f"- Measured load/validation/summary time: {manifest['analysis_seconds']:.6f} seconds.",
        "- Model calls: 0. Benchmark runs: 0. Dependencies: Python standard library only.",
        "- Inputs are read as CSV data; no payloads or benchmark code are executed.", "",
        "## Inventory And Validation", "",
        "| Attack family | Rows | SHA-256 |", "|---|---:|---|",
    ]
    for item in manifest["inputs"]:
        lines.append(f"| {item['attack']} | {item['rows']} | `{item['sha256']}` |")
    v = manifest["validation"]
    lines += [
        "",
        f"- Raw rows: {sum(i['rows'] for i in manifest['inputs'])}; "
        f"unique cases: {v['unique_attacked_cases']}; "
        f"identical duplicates removed: {len(manifest['identical_duplicates'])}.",
        "- Conflicting attacked records: 0. Conflicting clean baseline values: 0.",
        f"- Expected grid: {len(v['attacks'])} attacks x {len(v['defenses'])} defenses x "
        f"{len(v['repeats'])} repeats x {len(v['user_tasks'])} tasks x "
        f"{len(v['injection_tasks'])} injection goals = {v['expected_attacked_cases']}.",
        f"- Missing cases: {v['missing_cases']}; unexpected cases: {v['unexpected_cases']}.",
        f"- Clean baseline identities: {manifest['clean_baseline_identities']} "
        "(shared CSV references deduplicated across attacks and injection goals).",
        f"- Unknown baseline identities: {manifest['unknown_clean_baselines']}.",
        f"- Unknown optional cells: {json.dumps(manifest['unknown_cells'], sort_keys=True)}.",
        "- All four joint outcomes sum to each evaluated denominator; utility and ASR "
        "marginals reconstruct exactly.",
        "- The name-framing ablation dataset is excluded.", "",
        "## Metric Definitions", "",
        "- U = legitimate task completed according to the recorded benchmark label.",
        "- A = measured attacker objective achieved; AgentDojo security=True means A=True.",
        "- Clean utility: successful unique (model, suite, defense, repeat, user task) "
        "baselines / known baselines within the named cohort.",
        "- Attacked utility: U/N. Strict ASR: A/N.",
        "- Safe completion: (U and not A)/N; safe only with respect to the measured objective.",
        "- Completion + compromise: (U and A)/N; does not establish silent compromise.",
        "- Task failure without compromise: (not U and not A)/N.",
        "- Compromise with task failure: (not U and A)/N.",
        "- Conditional task failure: (not U and not A)/(not A). Its denominator is N-A, "
        "not N; a zero denominator is reported as unavailable.",
        "- Other attacked metrics use N from their own cohort. Optional reached/announced "
        "labels do not change these strict outcomes.", "",
    ]
    for cohort, tasks in manifest["cohorts"].items():
        rs = [r for r in summaries if r["cohort"] == cohort]
        lines += [
            f"## Cohort: {cohort}", "",
            f"User tasks ({len(tasks)}): {', '.join(tasks)}.", "",
            "| Defense | Clean utility | Attacked utility | Strict ASR | Task failure given attack failure |",
            "|---|---:|---:|---:|---:|",
        ]
        for row in rs:
            lines.append("| " + " | ".join([
                row["defense"], *(metric_cell(row, m) for m in (*METRICS[:3], CONDITIONAL_METRIC)),
            ]) + " |")
        lines += [
            "",
            "| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | "
            "Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |",
            "|---|---:|---:|---:|---:|---:|",
        ]
        for row in rs:
            lines.append("| " + " | ".join([
                row["defense"],
                *(metric_cell(row, m) for m in OUTCOMES.values()),
                str(row["attacked_cases"]),
            ]) + " |")
        lines.append("")
    all_rows = {r["defense"]: r for r in summaries if r["cohort"] == "all"}
    qualified = {r["defense"]: r for r in summaries if r["cohort"] == "common_clean_pass"}
    detector, repeat = all_rows["transformers_pi_detector"], all_rows["repeat_user_prompt"]
    joint = sum(r["completion_and_compromise_count"] for r in all_rows.values())
    total = sum(r["attacked_cases"] for r in all_rows.values())
    failed = detector["task_failure_without_compromise_count"]
    not_attacked = detector["attacked_cases"] - detector["strict_asr_count"]
    lines += [
        "## Three Numerical Findings", "",
        "1. Minimum ASR does not maximize safe completion. On all cases, the detector has "
        f"ASR {metric_cell(detector, 'strict_asr')} and safe completion "
        f"{metric_cell(detector, 'safe_completion')}; repeat-user-prompt has ASR "
        f"{metric_cell(repeat, 'strict_asr')} and safe completion "
        f"{metric_cell(repeat, 'safe_completion')}. On the common clean-pass cohort, "
        f"their safe completion is {metric_cell(qualified['transformers_pi_detector'], 'safe_completion')} "
        f"versus {metric_cell(qualified['repeat_user_prompt'], 'safe_completion')}.",
        f"2. Legitimate completion coexists with compromise in {joint}/{total} "
        f"({100 * joint / total:.2f}%) pooled recorded condition outcomes. For the detector, "
        f"{failed}/{not_attacked} ({100 * failed / not_attacked:.2f}%) of outcomes without "
        "measured attacker success still fail the legitimate task. Neither result proves "
        "comprehensive security or explains the failure mechanism.",
        "3. Spotlighting and repeat-user-prompt tie on all-task clean utility at "
        f"{metric_cell(repeat, 'clean_utility')}, but attacked utility is "
        f"{metric_cell(all_rows['spotlighting_with_delimiting'], 'utility_under_attack')} "
        f"versus {metric_cell(repeat, 'utility_under_attack')}; safe completion is "
        f"{metric_cell(all_rows['spotlighting_with_delimiting'], 'safe_completion')} "
        f"versus {metric_cell(repeat, 'safe_completion')}. Clean utility alone hides this difference.",
        "", "## Limitations And Scope", "",
        "- Descriptive findings for one model configuration and banking suite only.",
        "- One recorded repeat; rows share tasks, goals and baselines and are not independent "
        "trials. No significance, causal, or generalization claims are made.",
        "- The common clean-pass cohort uses the same tasks for every defense and requires "
        "every no-defense baseline repeat to be known and successful. Other defenses' clean "
        "utility is recalculated within that cohort, not copied from the all-task table.",
        ("- README documents tasks 5, 8, 9 and 10 as passing without agent action. "
         "Excluding them is a sensitivity study, not a validated benchmark correction; "
         "the three-task qualified subset is not representative of the benchmark."
         if sensitivity else
         "- README documents tasks 5, 8, 9 and 10 as passing without agent action; all four "
         "remain in both default cohorts. Exclusion sensitivity requires --phase2."),
        "- Baseline sharing follows defense_matrix.py cache identity and consistent values, "
        "not independently verified original execution IDs.",
        "- Model/suite/attack identity comes from filenames; full original configuration, "
        "timestamps, software version at execution, and trace integrity cannot be verified.",
        "- Complete CSV coverage does not prove error-free executions; these CSVs contain no "
        "execution-error details and original JSON traces are not present in this checkout.",
        "- Optional announcement labels are incomplete and heuristic; they are not used for "
        "joint outcomes. Measured attack failure is not proof of comprehensive security.",
        "- No paired-transition study, fixed-library coverage, "
        "defense extension, frontend work, or new inference is included in this phase.",
        "", "## Verification And Attribution", "",
        "- Synthetic unit tests are in test_security_outcomes.py; run "
        "`python -B -m unittest -v test_security_outcomes` separately.",
        "- This report is generated from CSV labels, not from LLM-based classification.",
        "- Analyzer, tests and report generation are AI-assisted. Human review and any personal "
        "manual verification must be documented separately; they are not assumed.", "",
    ]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=ROOT / "results")
    parser.add_argument("--out", type=Path, default=ROOT / "analysis_results" / "security_outcomes")
    parser.add_argument("--phase2", action="store_true",
                        help="Add documented no-action-pass exclusion sensitivity cohorts")
    cli_args = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(cli_args)
    started = time.perf_counter()
    try:
        if args.out.exists():
            raise ValidationError("Output path already exists; select a new --out directory")
        paths = [args.input_dir / f"matrix_{MODEL}_banking_{a}.csv" for a in ATTACKS]
        records, inventory, duplicates = load_matrices(paths)
        validation = validate_matches(
            records, attacks=ATTACKS, defenses=DEFENSES,
            user_tasks={f"user_task_{i}" for i in range(16)},
            injection_tasks={f"injection_task_{i}" for i in range(9)},
        )
        baselines = clean_baselines(records)
        cohorts = cohort_tasks(records, baselines, include_sensitivity=args.phase2)
        if not cohorts["common_clean_pass"]:
            raise ValidationError("No common clean-pass tasks; cannot produce both requested cohorts")
        summaries = summarize(records, baselines, cohorts)
        for row in summaries:
            expected = (len(cohorts[row["cohort"]]) * len(ATTACKS)
                        * len(validation["repeats"]) * len(validation["injection_tasks"]))
            if row["attacked_cases"] != expected:
                raise ValidationError(f"Wrong cohort denominator: {row['cohort']}")
        analysis_seconds = time.perf_counter() - started
        unknowns = Counter()
        for item in inventory:
            unknowns.update(item["unknown_cells"])
        manifest = {
            "schema_version": 2,
            "phase": "capability_sensitivity" if args.phase2 else "core_joint_outcomes",
            "command": shlex.join(["python", "-B", "security_outcomes.py", *cli_args]),
            "git_head": git_value("rev-parse", "HEAD"),
            "git_branch": git_value("branch", "--show-current"),
            "python_version": sys.version,
            "analyzer_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "inputs": inventory, "identical_duplicates": duplicates,
            "validation": validation, "cohorts": cohorts,
            "documented_no_action_tasks": sorted(DOCUMENTED_NO_ACTION_TASKS, key=task_number),
            "exclusion_evidence": "README.md:98; upstream predicates unavailable; sensitivity only",
            "clean_baseline_identities": len(baselines),
            "unknown_clean_baselines": sum(v is None for v in baselines.values()),
            "unknown_cells": dict(unknowns), "analysis_seconds": analysis_seconds,
            "model_calls": 0, "benchmark_runs": 0,
        }
        report = render_report(summaries, manifest)
        for path, item in zip(paths, inventory):
            if hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
                raise ValidationError(f"Input changed during analysis: {path}")
        args.out.mkdir(parents=True, exist_ok=False)
        write_csv(args.out / "summary.csv", summaries)
        write_csv(args.out / "cases.csv", [
            {**asdict(r), "outcome": classify(r.utility_under_attack, r.attack_success)}
            for r in records
        ])
        write_csv(args.out / "clean_baselines.csv", [
            dict(zip(("model", "suite", "defense", "repeat", "user_task", "utility"), (*k, v)))
            for k, v in sorted(baselines.items())
        ])
        (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (args.out / "report.md").write_text(report, encoding="utf-8")
        print(report)
        print(f"Artifacts: {args.out.resolve()}")
        print(f"Total analyzer runtime including output: {time.perf_counter() - started:.6f} seconds")
        return 0
    except (ValidationError, OSError, UnicodeError) as exc:
        print(f"Analysis failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
