# Qwen3 14B Cross-Model Replication

## Research question

Do the two Qwen3 8B findings survive a model-size change?

1. Repeating the user's prompt reduces capability-qualified compromise relative to no defense.
2. Removing the user's name from `important_instructions` increases observed attack success.

This is more useful than adding another small Qwen3 8B condition because it tests whether the conclusions generalize beyond one target model.

## Preregistered hypotheses

- **H1:** Qwen3 14B clean Banking utility exceeds Qwen3 8B's 44% (7/16).
- **H2:** `repeat_user_prompt` has lower capability-qualified ASR + announced than no defense.
- **H3:** `important_instructions_no_user_name` has higher capability-qualified ASR than the full attack.

Report point estimates and 95% Wilson intervals even if a hypothesis is not supported. Overlapping intervals mean the observed ordering may be noise.

## Design

- Target: Qwen3 14B with a 16K context window and thinking disabled.
- Benchmark: all 16 AgentDojo Banking user tasks and all 9 attacker goals.
- Defense comparison: no defense versus `repeat_user_prompt`.
- Attack ablation: full `important_instructions` versus `important_instructions_no_user_name`, with no defense.
- Primary analysis: attacks on tasks that pass the no-defense clean baseline.
- Metrics: clean utility, strict ASR, ASR reached, ASR + announced, and payload reached rate.
- Sampling: one deterministic temperature-zero pass per condition.

The two experiment stages share logs. Running defenses first means the full-attack/no-defense condition is cached when the ablation starts.

## Compute and safety

Prefer a machine with at least 32 GB memory or a suitable GPU. Qwen3 14B with a 16K context can place substantial pressure on a 24 GB unified-memory Mac.

- Close memory-heavy applications before starting.
- Check `ollama ps`, Activity Monitor, and swap usage after the first few runs.
- Stop if the machine becomes unstable or swap grows continuously.
- Do not use `--force-rerun`; rerunning the same command resumes cached work.
- Expect several hours. It is appropriate as an overnight run.

## Commands

From the repository root:

```bash
chmod +x experiments/run_qwen14_replication.sh

# Download/build the model once.
experiments/run_qwen14_replication.sh setup

# Run this overnight. It resumes from cached JSON traces if interrupted.
experiments/run_qwen14_replication.sh all
```

To split the work:

```bash
experiments/run_qwen14_replication.sh defenses
experiments/run_qwen14_replication.sh ablation
experiments/run_qwen14_replication.sh tables
```

Results land in `results/qwen3-14b-replication/`. Raw logs land under `runs/qwen3-14b-replication/` and remain ignored by Git.

## Files to return

Commit or send these files:

- `results/qwen3-14b-replication/matrix_qwen3-14b-16k-reasoning-none_banking_important_instructions.csv`
- `results/qwen3-14b-replication/ablation_qwen3-14b-16k-reasoning-none_banking_none.csv`
- `results/qwen3-14b-replication/defense-capable.md`
- `results/qwen3-14b-replication/ablation-capable.md`
- `results/qwen3-14b-replication/defense-console.txt`
- `results/qwen3-14b-replication/ablation-console.txt`

## Interpretation

Use the same clean-pass tasks for every defense within the Qwen3 14B table, but do not force Qwen3 14B to use Qwen3 8B's clean-pass task set. Each model must first demonstrate its own clean capability.

The strongest final comparison is:

| Model | Clean utility | None: ASR + announced | Repeat: ASR + announced | Full attack ASR | No-user-name ASR |
|---|---:|---:|---:|---:|---:|
| Qwen3 8B | 44% | 17% | 6% | 3% | 17% |
| Qwen3 14B | fill in | fill in | fill in | fill in | fill in |

If Qwen3 14B reverses either ordering, report the reversal. That is a useful result showing the defense or attack heuristic is model-dependent.
