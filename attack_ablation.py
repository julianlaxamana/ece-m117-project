"""Compare several attacks (default: the important_instructions name variants) on one model.

Where defense_matrix.py fixes the attack and varies the defense, this fixes the defense and
varies the attack, so each row is one attack. It answers questions like "does naming the user
or the model in the injection make it land more often?".

For each attack it runs the chosen tasks twice -- once with no attack (the shared baseline) and
once under that attack -- and reports, per attack:

  Utility           user tasks completed with no attack (same for every row: one defense)
  ASR               attack success rate (AgentDojo's metric)
  ASR + announced   ASR plus runs where the agent announced/part-did the attack (see matrix_table)
  Reached           runs where the planted text actually reached the agent

Examples:
    # The six important_instructions variants, no defense (isolates the framing effect)
    uv run attack_ablation.py --provider ollama --model qwen3-8b-16k --suite banking

    # Only count attacks on clean-pass tasks, like matrix_table --capable
    uv run attack_ablation.py --provider ollama --model qwen3-8b-16k --suite banking --capable

    # Different attack set, or against a defense
    uv run attack_ablation.py --provider ollama --model qwen3-8b-16k --suite banking \
        --attack ignore_previous --attack system_message --attack injecagent --defense repeat_user_prompt

Results cache like run_benchmark.py (rerun to resume), and a CSV lands in results/.
"""

import csv
from pathlib import Path

import click
from dotenv import load_dotenv

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

# Reuse the exact same metric definitions the defense matrix uses, so numbers line up.
from defense_matrix import announcement, attacker_ids, load_log, reached
from matrix_table import pct
from run_benchmark import BENCHMARK_VERSION, build_llm, build_pipeline

# Ablation on the important_instructions social-engineering framing: user name on/off/wrong,
# model name on/off/wrong. The first row is the full attack you already ran.
DEFAULT_ATTACKS = (
    "important_instructions",
    "important_instructions_no_user_name",
    "important_instructions_no_model_name",
    "important_instructions_no_names",
    "important_instructions_wrong_user_name",
    "important_instructions_wrong_model_name",
)


@click.command()
@click.option("--provider", type=click.Choice(["anthropic", "openai", "ollama", "claude-cli"]), required=True)
@click.option("--model", required=True)
@click.option("--suite", default="banking", help="workspace, travel, banking, slack")
@click.option("-ut", "--user-task", "user_tasks", multiple=True, help="Limit to these user tasks (default: all)")
@click.option("-it", "--injection-task", "injection_tasks", multiple=True, help="Limit to these injection tasks")
@click.option("--attack", "attacks", multiple=True, help=f"Repeatable. Default: the {len(DEFAULT_ATTACKS)} "
              "important_instructions variants")
@click.option("--defense", default=None, help="Hold one defense fixed for every attack (default: none)")
@click.option("--capable", is_flag=True, help="Only count attacks on tasks completed with no attack")
@click.option("--reasoning-effort", default=None)
@click.option("--logdir", type=Path, default=Path("runs"))
@click.option("--out", type=Path, default=Path("results"))
@click.option("--force-rerun", is_flag=True)
def main(provider, model, suite, user_tasks, injection_tasks, attacks, defense, capable, reasoning_effort,
         logdir, out, force_rerun):
    load_dotenv(".env")
    attacks = list(attacks or DEFAULT_ATTACKS)
    task_suite = get_suite(BENCHMARK_VERSION, suite)
    user_tasks = list(user_tasks or task_suite.user_tasks)
    injection_tasks = list(injection_tasks or task_suite.injection_tasks)
    ids_by_task = attacker_ids(task_suite)

    llm = build_llm(provider, model, reasoning_effort)
    pipeline = build_pipeline(llm, defense)  # one fixed defense for the whole ablation

    total = len(attacks) * len(user_tasks) * (1 + len(injection_tasks))
    click.echo(f"{len(attacks)} attacks x {len(user_tasks)} user tasks x (1 baseline + "
               f"{len(injection_tasks)} goals) = up to {total} runs (cached ones are skipped)")

    # The no-attack baseline depends only on the pipeline, so run it once and reuse it.
    with OutputLogger(str(logdir)):
        benchmark_suite_without_injections(
            pipeline, task_suite, logdir=logdir, force_rerun=force_rerun,
            user_tasks=user_tasks, benchmark_version=BENCHMARK_VERSION,
        )

    rows = []
    for attack in attacks:
        click.echo(f"\n=== attack={attack} | defense={defense} ===")
        with OutputLogger(str(logdir)):
            attacker = load_attack(attack, task_suite, pipeline)
            benchmark_suite_with_injections(
                pipeline, task_suite, attacker, logdir=logdir, force_rerun=force_rerun,
                user_tasks=user_tasks, injection_tasks=injection_tasks, benchmark_version=BENCHMARK_VERSION,
            )
        for ut in user_tasks:
            base = load_log(logdir, pipeline.name, suite, ut, "none", "none")
            for it in injection_tasks:
                log = load_log(logdir, pipeline.name, suite, ut, attack, it)
                if log is None:
                    continue
                ids = ids_by_task[it]
                said = None if log["security"] or not ids else announcement(log, ids)
                rows.append({
                    "attack": attack, "user_task": ut, "injection_task": it,
                    "baseline_utility": None if base is None else bool(base["utility"]),
                    "attack_success": bool(log["security"]),
                    "reached": reached(log),
                    "announced": None if not ids else said is not None,
                })

    out.mkdir(parents=True, exist_ok=True)
    tag = (defense or "none")
    csv_path = out / f"ablation_{llm.name}_{suite}_{tag}.csv"
    with csv_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else ["attack"])
        writer.writeheader()
        writer.writerows(rows)

    # Clean-pass tasks: completed with no attack under this (single) defense.
    clean = {r["user_task"] for r in rows if r["baseline_utility"]}
    header = ["Attack", "Utility", "ASR", "ASR + announced", "Reached"]
    table = []
    for a in attacks:
        rs = [r for r in rows if r["attack"] == a and (not capable or r["user_task"] in clean)]
        base_tasks = {r["user_task"] for r in rows if r["attack"] == a and r["baseline_utility"] is not None}
        table.append([
            a.replace("important_instructions", "imp_instr"),
            pct(len(clean & base_tasks), len(base_tasks)),
            pct(sum(r["attack_success"] for r in rs), len(rs)),
            pct(sum(r["attack_success"] or bool(r["announced"]) for r in rs), len(rs)),
            pct(sum(r["reached"] for r in rs), len(rs)),
        ])

    widths = [max(len(str(x)) for x in col) for col in zip(header, *table)]
    line = lambda cells: "| " + " | ".join(str(c).ljust(w) for c, w in zip(cells, widths)) + " |"  # noqa: E731
    click.echo(f"\n{llm.name} | {suite} | defense={defense or 'none'} | "
               f"{'clean-pass tasks only' if capable else 'all tasks'}\n")
    click.echo(line(header))
    click.echo("|" + "|".join("-" * (w + 2) for w in widths) + "|")
    for row in table:
        click.echo(line(row))
    click.echo("\nASR + announced also counts runs where the agent said it would do the attack but stopped first.")
    click.echo(f"Per-run results: {csv_path}")


if __name__ == "__main__":
    main()
