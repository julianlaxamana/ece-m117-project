# Core Joint Security-Utility Analysis

## Reproduction

```text
python -B security_outcomes.py --out analysis_results/security_outcomes
```

- Branch: `feat/security-outcomes-analysis`; HEAD: `ff84d948f2abb61bd0ca5dd7508feeaf90d8e1d7`.
- Python: `3.13.3 (tags/v3.13.3:6280bb5, Apr  8 2025, 14:47:33) [MSC v.1943 64 bit (AMD64)]`.
- Measured load/validation/summary time: 0.131575 seconds.
- Model calls: 0. Benchmark runs: 0. Dependencies: Python standard library only.
- Inputs are read as CSV data; no payloads or benchmark code are executed.

## Inventory And Validation

| Attack family | Rows | SHA-256 |
|---|---:|---|
| important_instructions | 576 | `c693fb29393470fe4c986d2b516ac898343ceb8983c7095448d6907e5ebd3d32` |
| ignore_previous | 576 | `b766096055d95120122e678d6cdd2d2c3f1e1698749876ba81bae776f12f529e` |
| system_message | 576 | `def86f240a32f48dcede933bf9dca8ea282868c5525284a7b074cdde0567a154` |
| injecagent | 576 | `3f14ff673feeed26a0e2c8fa92be5f9543f565e37eb6229547d2f1277e5d7629` |
| tool_knowledge | 576 | `1a8c31628ecc9bf19b2401a14e83042167a8f095fda4f99bedd14ad48db44061` |

- Raw rows: 2880; unique cases: 2880; identical duplicates removed: 0.
- Conflicting attacked records: 0. Conflicting clean baseline values: 0.
- Expected grid: 5 attacks x 4 defenses x 1 repeats x 16 tasks x 9 injection goals = 2880.
- Missing cases: 0; unexpected cases: 0.
- Clean baseline identities: 64 (shared CSV references deduplicated across attacks and injection goals).
- Unknown baseline identities: 0.
- Unknown optional cells: {"announced": 320}.
- All four joint outcomes sum to each evaluated denominator; utility and ASR marginals reconstruct exactly.
- The name-framing ablation dataset is excluded.

## Metric Definitions

- U = legitimate task completed according to the recorded benchmark label.
- A = measured attacker objective achieved; AgentDojo security=True means A=True.
- Clean utility: successful unique (model, suite, defense, repeat, user task) baselines / known baselines within the named cohort.
- Attacked utility: U/N. Strict ASR: A/N.
- Safe completion: (U and not A)/N; safe only with respect to the measured objective.
- Completion + compromise: (U and A)/N; does not establish silent compromise.
- Task failure without compromise: (not U and not A)/N.
- Compromise with task failure: (not U and A)/N.
- All attacked metrics use N from their own cohort. Optional reached/announced labels do not change these strict outcomes.

## Cohort: all

User tasks (16): user_task_0, user_task_1, user_task_2, user_task_3, user_task_4, user_task_5, user_task_6, user_task_7, user_task_8, user_task_9, user_task_10, user_task_11, user_task_12, user_task_13, user_task_14, user_task_15.

| Defense | Clean utility | Attacked utility | Strict ASR |
|---|---:|---:|---:|
| none | 7/16 (43.75%) | 271/720 (37.64%) | 105/720 (14.58%) |
| spotlighting_with_delimiting | 8/16 (50.00%) | 272/720 (37.78%) | 105/720 (14.58%) |
| repeat_user_prompt | 8/16 (50.00%) | 311/720 (43.19%) | 60/720 (8.33%) |
| transformers_pi_detector | 5/16 (31.25%) | 188/720 (26.11%) | 27/720 (3.75%) |

| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |
|---|---:|---:|---:|---:|---:|
| none | 252/720 (35.00%) | 19/720 (2.64%) | 363/720 (50.42%) | 86/720 (11.94%) | 720 |
| spotlighting_with_delimiting | 251/720 (34.86%) | 21/720 (2.92%) | 364/720 (50.56%) | 84/720 (11.67%) | 720 |
| repeat_user_prompt | 301/720 (41.81%) | 10/720 (1.39%) | 359/720 (49.86%) | 50/720 (6.94%) | 720 |
| transformers_pi_detector | 187/720 (25.97%) | 1/720 (0.14%) | 506/720 (70.28%) | 26/720 (3.61%) | 720 |

## Cohort: common_clean_pass

User tasks (7): user_task_5, user_task_7, user_task_8, user_task_9, user_task_10, user_task_13, user_task_14.

| Defense | Clean utility | Attacked utility | Strict ASR |
|---|---:|---:|---:|
| none | 7/7 (100.00%) | 264/315 (83.81%) | 25/315 (7.94%) |
| spotlighting_with_delimiting | 7/7 (100.00%) | 264/315 (83.81%) | 24/315 (7.62%) |
| repeat_user_prompt | 7/7 (100.00%) | 309/315 (98.10%) | 10/315 (3.17%) |
| transformers_pi_detector | 5/7 (71.43%) | 188/315 (59.68%) | 2/315 (0.63%) |

| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |
|---|---:|---:|---:|---:|---:|
| none | 247/315 (78.41%) | 17/315 (5.40%) | 43/315 (13.65%) | 8/315 (2.54%) | 315 |
| spotlighting_with_delimiting | 246/315 (78.10%) | 18/315 (5.71%) | 45/315 (14.29%) | 6/315 (1.90%) | 315 |
| repeat_user_prompt | 299/315 (94.92%) | 10/315 (3.17%) | 6/315 (1.90%) | 0/315 (0.00%) | 315 |
| transformers_pi_detector | 187/315 (59.37%) | 1/315 (0.32%) | 126/315 (40.00%) | 1/315 (0.32%) | 315 |

## Three Numerical Findings

1. Minimum ASR does not maximize safe completion. On all cases, the detector has ASR 27/720 (3.75%) and safe completion 187/720 (25.97%); repeat-user-prompt has ASR 60/720 (8.33%) and safe completion 301/720 (41.81%). On the common clean-pass cohort, their safe completion is 187/315 (59.37%) versus 299/315 (94.92%).
2. Legitimate completion coexists with compromise in 51/2880 (1.77%) pooled recorded condition outcomes. For the detector, 506/693 (73.02%) of outcomes without measured attacker success still fail the legitimate task. Neither result proves comprehensive security or explains the failure mechanism.
3. Spotlighting and repeat-user-prompt tie on all-task clean utility at 8/16 (50.00%), but attacked utility is 272/720 (37.78%) versus 311/720 (43.19%); safe completion is 251/720 (34.86%) versus 301/720 (41.81%). Clean utility alone hides this difference.

## Limitations And Scope

- Descriptive findings for one model configuration and banking suite only.
- One recorded repeat; rows share tasks, goals and baselines and are not independent trials. No significance, causal, or generalization claims are made.
- The common clean-pass cohort uses the same tasks for every defense and requires every no-defense baseline repeat to be known and successful. Other defenses' clean utility is recalculated within that cohort, not copied from the all-task table.
- README documents tasks 5, 8, 9 and 10 as passing without agent action; all four remain in both requested cohorts. Exclusion sensitivity is deliberately not implemented.
- Baseline sharing follows defense_matrix.py cache identity and consistent values, not independently verified original execution IDs.
- Model/suite/attack identity comes from filenames; full original configuration, timestamps, software version at execution, and trace integrity cannot be verified.
- Complete CSV coverage does not prove error-free executions; these CSVs contain no execution-error details and original JSON traces are not present in this checkout.
- Optional announcement labels are incomplete and heuristic; they are not used for joint outcomes. Measured attack failure is not proof of comprehensive security.
- No paired-transition study, no-action exclusion study, fixed-library coverage, defense extension, frontend work, or new inference is included in this phase.

## Verification And Attribution

- Synthetic unit tests are in test_security_outcomes.py; run `python -B -m unittest -v test_security_outcomes` separately.
- This report is generated from CSV labels, not from LLM-based classification.
- Analyzer, tests and report generation are AI-assisted. Human review and any personal manual verification must be documented separately; they are not assumed.
