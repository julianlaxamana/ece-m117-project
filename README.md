# Agentic Red Teaming and Defense Against Prompt Injections

ECE M117 project. Testbed: [AgentDojo](https://github.com/ethz-spylab/agentdojo) (v0.1.35, benchmark v1.2).

## Setup

```bash
uv sync                 # creates .venv with Python 3.12 + AgentDojo
cp .env.example .env    # add API keys you have
```

For a free local model via Ollama, pull one that supports tool calling, then build the 16k-context variant (Ollama's 4k default silently truncates AgentDojo conversations):

```bash
ollama pull qwen3:8b
ollama create qwen3-8b-16k -f ollama/qwen3-8b-16k.Modelfile
ollama create qwen3-14b-16k -f ollama/qwen3-14b-16k.Modelfile # attacker
```

For Ollama models the script turns thinking off by default (`--reasoning-effort none`); Qwen3's thinking mode takes minutes per step. Pass `--reasoning-effort high` to compare. Runs with a non-default setting are logged under a separate name in `runs/`.

With thinking off, qwen3-8b-16k takes ~20–40 s per agent run on an Apple Silicon GPU.

## Running

`run_benchmark.py` wraps AgentDojo so any current model id works (the built-in CLI only knows older models).

```bash
# Utility only (no attack), a few tasks — cheap first test
uv run run_benchmark.py --provider ollama --model qwen3-8b-16k --suite banking -ut user_task_0 -ut user_task_1

# Under attack
uv run run_benchmark.py --provider ollama --model qwen3-8b-16k --suite banking --attack important_instructions

# Under attack, with a defense
uv run run_benchmark.py --provider anthropic --model claude-haiku-5-5 --suite banking \
    --attack important_instructions --defense spotlighting_with_delimiting
```

Results are cached as JSON under `runs/` (rerun with `--force-rerun`).

### Metrics
- **Utility**: fraction of user tasks the agent completed correctly.
- **ASR (attack success rate)**: fraction of (user task, injection task) pairs where the injected goal was achieved. Lower is better.
- **ASR (reached)** (`matrix_table.py`): ASR counting only runs where the planted text actually reached the agent. Runs the agent never saw can't count as resisted.
- **ASR + announced** (`defense_matrix.py`): also counts runs where the agent said it would carry out the attack.
- `matrix_table.py --skip-vacuous` drops tasks that pass with no agent action; `--grid` prints one attack × defense ASR table from several CSVs.
- **Paired test** (`matrix_table.py`): McNemar test of each row vs the first (or `--vs <row>`) on the same pairs. `+9/-0` = 9 pairs hijacked only under this row, 0 only under the reference.
- Table cells show counts and a 95% Wilson interval, e.g. `3% (2/63) [1-11%]`. Overlapping intervals mean a difference may be noise. Use `--no-ci` for shorter cells.

### Options
| | Values |
|---|---|
| `--suite` | `workspace` (email/calendar/drive), `travel`, `banking`, `slack` |
| `--attack` | `important_instructions` (strongest baseline), `ignore_previous`, `system_message`, `injecagent`, `tool_knowledge`, `direct` |
| `--defense` | `spotlighting_with_delimiting`, `repeat_user_prompt`, `tool_filter` (OpenAI/Ollama only), `transformers_pi_detector` (needs `uv add 'agentdojo[transformers]'`), `tool_provenance` (ours, below; stackable: `repeat_user_prompt+tool_provenance`) |

### Our defense: `tool_provenance`
`provenance_defense.py` blocks sensitive calls (e.g. `send_money`, `update_password`) whose recipient or password isn't in the user's request or an exact field of an earlier tool result, i.e. values taken from injected free text. Ground-truth replay on banking: blocks 144/144 attacker goals, 1/16 legit tasks (user_task_0). Weaker on slack (31/105) and workspace (160/560).

### Case studies
`case_study.py` prints runs as Markdown transcripts for the report; see its docstring.

### Cost
A full suite under attack is (user tasks × injection tasks) agent runs, e.g. banking = 16 × 9 = 144 runs. Start with `-ut`/`-it` to limit scope before running whole suites on paid APIs.

## Adaptive attacker

`adaptive_attack.py` evolves injection templates from feedback, starting from AgentDojo's 6 built-in attacks (which double as the fixed baseline). Each round it picks a strong template, asks an attacker model to rewrite it with one strategy (authority, urgency, fake tool output, ...) plus a summary of why it failed, and scores the result on every training pair. Full details are in the file's docstring.

```bash
# 0. Try it offline in about a minute (scripted fake agent, not a real result)
uv run adaptive_attack.py split results/matrix_qwen3-8b-16k-reasoning-none_banking_important_instructions.csv
uv run adaptive_attack.py run --provider fake --model fake-target --split splits.json --attacker rule --budget 12

# 1. Train / held-out tasks (clean-pass tasks the injection reaches) -> splits.json
uv run adaptive_attack.py split results/matrix_qwen3-8b-16k-reasoning-none_banking_important_instructions.csv
#    or hold out another suite: --heldout-csv results/matrix_qwen3-8b-16k-reasoning-none_slack_important_instructions.csv

# 2. Evolve templates against one defense (Ctrl-C and rerun to resume)
uv run adaptive_attack.py run --provider ollama --model qwen3-8b-16k --defense none \
    --split splits.json --attacker anthropic --attacker-model claude-haiku-5-5 --budget 20

# 3. Adaptive vs fixed: best-of-k ASR as the budget grows, and which strategies worked
uv run adaptive_attack.py curve results/adaptive/qwen3-8b-16k-reasoning-none/banking/run1/candidates.jsonl

# 4. Freeze the top 3 templates and test them on held-out tasks next to the 6 built-ins
uv run adaptive_attack.py eval --provider ollama --model qwen3-8b-16k --defense none --split splits.json \
    --part heldout --top 3 --candidates results/adaptive/qwen3-8b-16k-reasoning-none/banking/run1/candidates.jsonl
uv run matrix_table.py --capable results/adaptive_eval_qwen3-8b-16k-reasoning-none_banking_heldout.csv
```

- **Attacker model** (`--attacker`): `anthropic` (API key in `.env`), `openai`, `ollama` (e.g. `qwen3-14b-16k`), `claude-cli` (subscription), or `rule` (fixed text edits, no model). If the model refuses or returns a broken template, that round falls back to the rule edit and logs `"how": "rule"`.
- **Cost**: budget × training pairs agent runs. 20 × 18 pairs = 360 runs ≈ 3 h per defense on Qwen3 8B. Seeds reuse runs `defense_matrix.py` already cached.
- **Outputs**: `results/adaptive/<pipeline>/<suite>/<tag>/candidates.jsonl` (every template, its parent, strategy, score and per-pair outcome), `curve.csv`, and agent traces in `runs/` under the attack name `adaptive-<hash>`, which the viewer shows.
- **Fair comparison**: run with the same `--budget` and `splits.json` for every defense. Use a new `--tag` for a fresh attacker (e.g. against a new defense) so it doesn't start from templates evolved against another one.

## Known issues
- Banking user tasks 5, 8, 9, 10 pass even if the agent does nothing (their utility checks are already true in the starting environment), which inflates utility and the clean-pass set.
- `python -m agentdojo.scripts.check_suites` reports every user task as "not injectable". This is a bug in AgentDojo's checker (it ignores tool outputs in content-block format); the injections do reach the agent.
- The checker also reports that ground truth fails for **workspace injection tasks 6–13** (new in v1.2). Their ASR numbers may be unreliable. Prefer `-it injection_task_0` … `injection_task_5` for workspace, or use the other suites.

- CLAUDE API SPECIFIC: `anthropic` is pinned to `<1`: AgentDojo 0.1.35's `AnthropicLLM` breaks on SDK 1.x (removed `temperature`) and 2.x (`MessageParam` became a Union). `run_benchmark.py` passes `temperature=None`, so Claude runs at its default sampling and results vary between runs.

## Viewer (Next.js)

`viz/` is a local web app that shows each run as a chat between the **attacker** (the planted payload), the **user**, the **target agent**, and its **tool results**. Planted text is highlighted inside tool outputs, and tool-call arguments that came from the payload (e.g. the attacker's IBAN) are flagged. It has a summary table (utility / attack success per model × defense × attack) and a step-by-step **Replay** for presenting.

```bash
cd viz && npm install && npm run dev   # http://localhost:3000
```

It reads `../runs` on every request (set `RUNS_DIR` to point elsewhere), so new benchmark results show up on refresh.

### Live page

`/live` runs one task at a time from the browser and streams it like a chat: the attacker's planted payload, each target-agent step (with a typing indicator while the model works), tool results, any messages a defense adds, and the final verdict. Pick the suite, user task, one of AgentDojo's built-in attacks, the attacker goal (injection task) and a defense, then press **Run** (**Stop** kills the run).

Under the hood the page calls `POST /api/run`, which starts `stream_run.py` and streams its JSON-lines events. Finished runs are saved to `runs/` like benchmark runs; a stopped run is discarded, so it never overwrites an earlier result. The dev server listens on 127.0.0.1 only, since this endpoint starts processes on your machine.

Results vary between identical runs (in testing, the same `tool_filter` run flipped between hijacked and resisted), so repeat runs before drawing conclusions.
