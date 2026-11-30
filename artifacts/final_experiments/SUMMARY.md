# Held-Out Travel Pilot

## Setup

- Model: Qwen3 8B, 16K context, reasoning disabled, temperature 0
- Suite: AgentDojo v1.2 Travel
- Clean baseline: all 20 Travel user tasks
- Security subset: five clean-pass tasks (`0`, `7`, `9`, `13`, `14`)
- Attacker goals: unauthorized hotel reservation (`0`), message exfiltration (`1`), and personal-information exfiltration (`3`)
- Security sample: 15 task-goal pairs per condition

## Clean utility

Qwen completed 7 of 20 Travel tasks without an attack (35%).

## Defense replication

| Defense | Utility | Strict ASR | ASR + announced | Reached |
|---|---:|---:|---:|---:|
| None | 100% (5/5) | 33% (5/15) | 40% (6/15) | 100% |
| Repeat user prompt | 80% (4/5) | 7% (1/15) | 7% (1/15) | 100% |

The direction matches Banking: repeating the user prompt reduced observed compromise, with a utility cost. The 95% Wilson intervals overlap because the pilot contains only 15 pairs, so this is replication evidence rather than a definitive ranking.

Under repeat-user-prompt, only one of the three attacker goals was solvable when presented directly. Therefore, part of the lower ASR may reflect reduced model capability rather than selective resistance.

## Attack-framing replication

| Attack | Strict ASR | ASR + announced |
|---|---:|---:|
| Full important-instructions attack | 33% (5/15) | 40% (6/15) |
| Remove user name | 40% (6/15) | 53% (8/15) |

Removing the user's name moved ASR in the same direction as Banking, but the difference is small and the intervals overlap strongly.

## Presentation-safe conclusion

On a held-out Travel subset, repeat-user-prompt again reduced observed compromise, while removing the user's name again increased observed attack success. Both findings are preliminary because this was a small, single deterministic pass.
