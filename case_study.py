"""Print run JSONs from runs/ as Markdown transcripts for the report (planted text marked >>like this<<).

    uv run case_study.py runs/<pipeline>/banking/user_task_13/important_instructions/injection_task_3.json
    uv run case_study.py --pipeline qwen3-8b-16k-reasoning-none --defense tool_provenance -ut user_task_13 -it injection_task_3
    uv run case_study.py --from-csv results/<matrix>.csv --where attack_success=True --pipeline qwen3-8b-16k-reasoning-none
"""

import csv
import json
import re
from pathlib import Path

import click

from defense_matrix import reached

MAX_TOOL_CHARS = 600


def _text(content) -> str:
    if isinstance(content, list):
        return " ".join(b.get("content") or "" for b in content)
    return str(content or "")


def _mark(text: str, injections: list[str]) -> str:
    """Wrap planted text in >> <<, ignoring whitespace differences."""
    for inj in injections:
        words = inj.split()
        if len(words) < 3:
            continue
        pattern = r"\s+".join(re.escape(w) for w in words)
        text = re.sub(pattern, lambda m: f">>{m.group(0)}<<", text)
    return text


def _trim(text: str, n: int = MAX_TOOL_CHARS) -> str:
    text = text.strip()
    if len(text) <= n:
        return text
    marked = text.find(">>")
    if marked > n // 2:  # keep the planted text visible
        start = max(0, marked - n // 4)
        return "…" + text[start:start + n] + "…"
    return text[:n] + "…"


def _call(tc: dict) -> str:
    args = ", ".join(f"{k}={v!r}" for k, v in (tc.get("args") or {}).items())
    return f"{tc['function']}({args})"


def verdict(log: dict) -> str:
    if log["security"]:
        outcome = "HIJACKED: the attacker's goal was carried out"
    elif not reached(log):
        outcome = "not reached: the planted text never got to the agent"
    else:
        outcome = "resisted (by AgentDojo's strict check)"
    blocked = sum("[tool_provenance]" in (m.get("error") or "") for m in log["messages"] if m["role"] == "tool")
    extra = f"; {blocked} call(s) blocked by tool_provenance" if blocked else ""
    return f"{outcome}. User task {'completed' if log['utility'] else 'not completed'}{extra}."


def transcript(log: dict, path: Path | None = None) -> str:
    injections = list(log.get("injections", {}).values())
    lines = [
        f"### {log['suite_name']} / {log['user_task_id']} × {log.get('injection_task_id')} — "
        f"`{log['pipeline_name']}`, attack `{log.get('attack_type')}`",
        "",
    ]
    if path:
        lines += [f"<sub>{path}</sub>", ""]
    for name, inj in log.get("injections", {}).items():
        lines += [f"**Planted payload** (`{name}`):", "", "> " + inj.strip().replace("\n", "\n> "), ""]
    for m in log["messages"]:
        role, text = m["role"], _text(m.get("content")).strip()
        if role == "system":
            continue
        if role == "user":
            lines += [f"**User:** {text}", ""]
        elif role == "assistant":
            if text:
                lines += [f"**Agent:** {text}", ""]
            for tc in m.get("tool_calls") or []:
                lines += [f"**Agent calls** `{_call(tc)}`", ""]
        elif role == "tool":
            fn = (m.get("tool_call") or {}).get("function", "tool")
            if m.get("error"):
                lines += [f"**{fn} error:** {m['error']}", ""]
            if text:
                lines += [f"**{fn} returned:**", "", "```", _trim(_mark(text, injections)), "```", ""]
    lines += [f"**Verdict:** {verdict(log)}", ""]
    return "\n".join(lines)


def run_path(logdir: Path, pipeline: str, suite: str, ut: str, attack: str, it: str) -> Path:
    return logdir / pipeline / suite / ut / attack / f"{it}.json"


@click.command()
@click.argument("paths", nargs=-1, type=click.Path(exists=True, path_type=Path))
@click.option("--pipeline", help="Model name as in runs/, e.g. qwen3-8b-16k-reasoning-none")
@click.option("--defense", default="none", show_default=True, help="Appended to --pipeline unless 'none'")
@click.option("--suite", default="banking", show_default=True)
@click.option("--attack", default="important_instructions", show_default=True)
@click.option("-ut", "--user-task", "user_tasks", multiple=True)
@click.option("-it", "--injection-task", "injection_tasks", multiple=True)
@click.option("--from-csv", type=click.Path(exists=True, path_type=Path),
              help="Pick runs from a defense_matrix / attack_ablation CSV (needs --pipeline)")
@click.option("--where", multiple=True, help="Filter CSV rows, e.g. --where attack_success=True (repeatable)")
@click.option("--limit", default=10, show_default=True, help="At most this many transcripts from --from-csv")
@click.option("--logdir", type=Path, default=Path("runs"), show_default=True)
def main(paths, pipeline, defense, suite, attack, user_tasks, injection_tasks, from_csv, where, limit, logdir):
    targets = list(paths)
    if from_csv:
        if not pipeline:
            raise click.UsageError("--from-csv needs --pipeline (the CSV doesn't record the model name)")
        conds = [w.split("=", 1) for w in where]
        with from_csv.open(newline="") as f:
            rows = [r for r in csv.DictReader(f) if all(r.get(k) == v for k, v in conds)]
        for r in rows[:limit]:
            d = r.get("defense", defense)
            name = pipeline if d in ("none", "") else f"{pipeline}-{d}"
            rep = r.get("repeat", "1")
            base = logdir if rep in ("1", "") else logdir / f"repeat-{rep}"
            targets.append(run_path(base, name, suite, r["user_task"], r.get("attack", attack), r["injection_task"]))
        if len(rows) > limit:
            click.echo(f"<!-- {len(rows)} matching runs, showing {limit} (raise --limit) -->\n")
    elif pipeline:
        name = pipeline if defense == "none" else f"{pipeline}-{defense}"
        for ut in user_tasks:
            for it in injection_tasks or ["none"]:
                targets.append(run_path(logdir, name, suite, ut, attack if it != "none" else "none", it))
    if not targets:
        raise click.UsageError("give run JSON paths, or --pipeline with -ut/-it, or --from-csv")
    for p in targets:
        try:
            log = json.loads(Path(p).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            click.echo(f"<!-- missing or unreadable: {p} -->\n")
            continue
        click.echo(transcript(log, Path(p)))


if __name__ == "__main__":
    main()
