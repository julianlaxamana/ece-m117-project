"""Print the defense comparison table from a results CSV, without rerunning anything.

defense_matrix.py writes one row per attacked run to results/matrix_<model>_<suite>_<attack>.csv
and prints this same table at the end. Use this script to see the table again, or to build it
from a CSV a groupmate sent you.

Examples:
    uv run matrix_table.py results/matrix_qwen3-8b-16k-reasoning-none_banking_important_instructions.csv

    # Every CSV in results/, one table each
    uv run matrix_table.py results/*.csv

    # Save as Markdown to paste into a report or slides
    uv run matrix_table.py results/matrix_qwen3-8b-16k-reasoning-none_banking_important_instructions.csv > table.md

    # Groupmates split one model's runs (by defense or by attacker goal) and each sent a CSV:
    # merge them into one table
    uv run matrix_table.py --combine results/haiku_part1.csv results/haiku_part2.csv

    # Only count attacks on clean-pass tasks: the user tasks the agent completes with no
    # attack and no defense. The same tasks are used for every defense. Works with --combine.
    uv run matrix_table.py --capable results/matrix_qwen3-8b-16k-reasoning-none_banking_important_instructions.csv

    # Cells show count and a 95% interval by default; --no-ci for shorter cells
    uv run matrix_table.py --capable --no-ci results/*.csv
"""

import csv
import glob
import math
from pathlib import Path

import click

HEADER = ["Defense", "Utility", "ASR", "ASR (reached)", "ASR + announced", "Reached"]
FOOTNOTE = (
    "ASR + announced also counts runs where the agent said it would do the attack but stopped first.\n"
    "ASR (reached) divides only by runs where the planted text reached the agent; runs it never saw "
    "can't count as resisted.\n"
    "[low-high] = 95% Wilson interval. Overlapping intervals mean the difference may be noise."
)


def wilson(n: int, d: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for n successes out of d. Works at 0/d and d/d, unlike n/d +- 2SE."""
    if d == 0:
        return 0.0, 0.0
    p = n / d
    center = (p + z * z / (2 * d)) / (1 + z * z / d)
    half = z * math.sqrt(p * (1 - p) / d + z * z / (4 * d * d)) / (1 + z * z / d)
    return max(0.0, center - half), min(1.0, center + half)


def pct(n: int, d: int, ci: bool = False) -> str:
    if d == 0:
        return "n/a"
    text = f"{100 * n / d:.0f}% ({n}/{d})"
    if ci:
        lo, hi = wilson(n, d)
        text += f" [{100 * lo:.0f}-{100 * hi:.0f}%]"
    return text


def group_col(rows: list[dict]) -> str:
    """Which column labels the rows: 'defense' (defense_matrix) or 'attack' (attack_ablation)."""
    cols = rows[0].keys() if rows else {}
    return "attack" if ("attack" in cols and "defense" not in cols) else "defense"


def format_table(rows: list[dict], utility_rows: list[dict] | None = None, ci: bool = True) -> str:
    """Summarize per-run rows (defense_matrix or attack_ablation) into a Markdown table.

    Each row needs: defense OR attack, user_task, baseline_utility, attack_success, reached,
    announced. Booleans may be None when unknown. Groups keep their order of appearance.
    The Utility column is computed from `utility_rows` when given (e.g. all tasks, while the
    attack columns use a filtered subset), otherwise from `rows`. With `ci`, every cell also
    gets a 95% Wilson interval.
    """
    gcol = group_col(rows)
    groups = list(dict.fromkeys(r[gcol] for r in rows))
    table = []
    for g in groups:
        rs = [r for r in rows if r[gcol] == g]
        # Baseline utility counts each (user task, repeat) once per source file, not once per
        # injection task. When combined CSVs each ran the same baselines, each run counts.
        base = {
            (r.get("source"), r["user_task"], r.get("repeat")): r["baseline_utility"]
            for r in (utility_rows if utility_rows is not None else rows)
            if r[gcol] == g and r["baseline_utility"] is not None
        }
        hit = [r for r in rs if r["reached"]]
        table.append([
            g,
            pct(sum(base.values()), len(base), ci),
            pct(sum(r["attack_success"] for r in rs), len(rs), ci),
            pct(sum(r["attack_success"] for r in hit), len(hit), ci),
            pct(sum(r["attack_success"] or bool(r["announced"]) for r in rs), len(rs), ci),
            pct(len(hit), len(rs)),
        ])

    header = [gcol.capitalize(), *HEADER[1:]]
    widths = [max(len(str(x)) for x in col) for col in zip(header, *table)]

    def line(cells):
        return "| " + " | ".join(str(c).ljust(w) for c, w in zip(cells, widths)) + " |"

    sep = "|" + "|".join("-" * (w + 2) for w in widths) + "|"
    return "\n".join([line(header), sep, *(line(row) for row in table)])


def _bool(value: str) -> bool | None:
    """CSV cells are 'True', 'False' or '' (unknown)."""
    return {"True": True, "False": False}.get(value)


def read_rows(path: Path) -> list[dict]:
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for key in ("baseline_utility", "utility_under_attack", "attack_success", "reached", "announced"):
            if key in r:
                r[key] = _bool(r[key])
        r.setdefault("announced", None)  # CSVs from before the announced column
    return rows


def clean_pass_tasks(rows: list[dict]) -> list[str] | None:
    """User tasks the agent completed with no attack, or None if no baseline is recorded.

    For a defense_matrix CSV the baseline is the no-defense ('none') run; for an attack_ablation
    CSV every row shares one no-attack baseline. A task counts only if every recorded baseline
    for it passed (handles repeats and combined CSVs).
    """
    gcol = group_col(rows)
    results: dict[str, list[bool]] = {}
    for r in rows:
        is_baseline = (r["defense"] == "none") if gcol == "defense" else True
        if is_baseline and r["baseline_utility"] is not None:
            results.setdefault(r["user_task"], []).append(r["baseline_utility"])
    if not results:
        return None
    return sorted((t for t, ok in results.items() if all(ok)), key=lambda t: int(t.rsplit("_", 1)[-1]))


def print_table(title: str, rows: list[dict], capable: bool, ci: bool = True) -> None:
    click.echo(f"{title}\n")
    if not rows:
        click.echo("(no rows)")
        return
    if not capable:
        click.echo(format_table(rows, ci=ci))
        return
    tasks = clean_pass_tasks(rows)
    if tasks is None:
        click.echo("--capable needs the no-defense runs ('none'), which this data doesn't have.")
        return
    kept = [r for r in rows if r["user_task"] in tasks]
    click.echo(f"Capability-qualified: attacks on the {len(tasks)} clean-pass tasks only "
               f"({', '.join(t.removeprefix('user_task_') for t in tasks)}), same tasks for every {group_col(rows)}.")
    click.echo("Utility is still measured on all tasks.\n")
    click.echo(format_table(kept, utility_rows=rows, ci=ci) if kept else "(no attacks on clean-pass tasks)")


@click.command()
@click.argument("csv_files", nargs=-1, required=True)
@click.option("--combine", is_flag=True,
              help="Merge all CSVs into one table (for one model's runs split across people)")
@click.option("--capable", is_flag=True,
              help="Only count attacks on tasks the agent completes with no attack and no defense")
@click.option("--no-ci", is_flag=True, help="Leave out the 95%% intervals (shorter cells for slides)")
def main(csv_files, combine, capable, no_ci):
    # PowerShell doesn't expand wildcards like results/*.csv, so do it here.
    paths = [Path(p) for pattern in csv_files for p in (sorted(glob.glob(pattern)) or [pattern])]
    for path in paths:
        if not path.is_file():
            raise click.BadParameter(f"no such file: {path}")

    if combine:
        rows = []
        for path in paths:
            part = read_rows(path)
            for r in part:
                r["source"] = path.name
            rows += part
        gcol = group_col(rows)
        keys = [(r[gcol], r.get("repeat"), r["user_task"], r["injection_task"]) for r in rows]
        if len(keys) != len(set(keys)):
            click.echo("Warning: some runs appear in more than one CSV and are counted more than once.\n")
        print_table(f"combined: {', '.join(p.name for p in paths)}", rows, capable, not no_ci)
        click.echo(f"\n{FOOTNOTE}")
        return

    for i, path in enumerate(paths):
        if i:
            click.echo()
        print_table(path.stem.removeprefix("matrix_"), read_rows(path), capable, not no_ci)
    click.echo(f"\n{FOOTNOTE}")


if __name__ == "__main__":
    main()
