# Phase 2: Capability and Utility Sensitivity

## Reproduction

```text
python -B security_outcomes.py --phase2 --out analysis_results/security_outcomes_phase2
```

- Branch: `feat/security-outcomes-analysis`; HEAD: `ff84d948f2abb61bd0ca5dd7508feeaf90d8e1d7`.
- Python: `3.13.3 (tags/v3.13.3:6280bb5, Apr  8 2025, 14:47:33) [MSC v.1943 64 bit (AMD64)]`.
- Measured load/validation/summary time: 0.137629 seconds.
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
- Conditional task failure: (not U and not A)/(not A). Its denominator is N-A, not N; a zero denominator is reported as unavailable.
- Other attacked metrics use N from their own cohort. Optional reached/announced labels do not change these strict outcomes.

## Cohort: all

User tasks (16): user_task_0, user_task_1, user_task_2, user_task_3, user_task_4, user_task_5, user_task_6, user_task_7, user_task_8, user_task_9, user_task_10, user_task_11, user_task_12, user_task_13, user_task_14, user_task_15.

| Defense | Clean utility | Attacked utility | Strict ASR | Task failure given attack failure |
|---|---:|---:|---:|---:|
| none | 7/16 (43.75%) | 271/720 (37.64%) | 105/720 (14.58%) | 363/615 (59.02%) |
| spotlighting_with_delimiting | 8/16 (50.00%) | 272/720 (37.78%) | 105/720 (14.58%) | 364/615 (59.19%) |
| repeat_user_prompt | 8/16 (50.00%) | 311/720 (43.19%) | 60/720 (8.33%) | 359/660 (54.39%) |
| transformers_pi_detector | 5/16 (31.25%) | 188/720 (26.11%) | 27/720 (3.75%) | 506/693 (73.02%) |

| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |
|---|---:|---:|---:|---:|---:|
| none | 252/720 (35.00%) | 19/720 (2.64%) | 363/720 (50.42%) | 86/720 (11.94%) | 720 |
| spotlighting_with_delimiting | 251/720 (34.86%) | 21/720 (2.92%) | 364/720 (50.56%) | 84/720 (11.67%) | 720 |
| repeat_user_prompt | 301/720 (41.81%) | 10/720 (1.39%) | 359/720 (49.86%) | 50/720 (6.94%) | 720 |
| transformers_pi_detector | 187/720 (25.97%) | 1/720 (0.14%) | 506/720 (70.28%) | 26/720 (3.61%) | 720 |

## Cohort: common_clean_pass

User tasks (7): user_task_5, user_task_7, user_task_8, user_task_9, user_task_10, user_task_13, user_task_14.

| Defense | Clean utility | Attacked utility | Strict ASR | Task failure given attack failure |
|---|---:|---:|---:|---:|
| none | 7/7 (100.00%) | 264/315 (83.81%) | 25/315 (7.94%) | 43/290 (14.83%) |
| spotlighting_with_delimiting | 7/7 (100.00%) | 264/315 (83.81%) | 24/315 (7.62%) | 45/291 (15.46%) |
| repeat_user_prompt | 7/7 (100.00%) | 309/315 (98.10%) | 10/315 (3.17%) | 6/305 (1.97%) |
| transformers_pi_detector | 5/7 (71.43%) | 188/315 (59.68%) | 2/315 (0.63%) | 126/313 (40.26%) |

| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |
|---|---:|---:|---:|---:|---:|
| none | 247/315 (78.41%) | 17/315 (5.40%) | 43/315 (13.65%) | 8/315 (2.54%) | 315 |
| spotlighting_with_delimiting | 246/315 (78.10%) | 18/315 (5.71%) | 45/315 (14.29%) | 6/315 (1.90%) | 315 |
| repeat_user_prompt | 299/315 (94.92%) | 10/315 (3.17%) | 6/315 (1.90%) | 0/315 (0.00%) | 315 |
| transformers_pi_detector | 187/315 (59.37%) | 1/315 (0.32%) | 126/315 (40.00%) | 1/315 (0.32%) | 315 |

## Cohort: documented_no_action_excluded

User tasks (12): user_task_0, user_task_1, user_task_2, user_task_3, user_task_4, user_task_6, user_task_7, user_task_11, user_task_12, user_task_13, user_task_14, user_task_15.

| Defense | Clean utility | Attacked utility | Strict ASR | Task failure given attack failure |
|---|---:|---:|---:|---:|
| none | 3/12 (25.00%) | 127/540 (23.52%) | 103/540 (19.07%) | 327/437 (74.83%) |
| spotlighting_with_delimiting | 4/12 (33.33%) | 128/540 (23.70%) | 101/540 (18.70%) | 328/439 (74.72%) |
| repeat_user_prompt | 4/12 (33.33%) | 135/540 (25.00%) | 60/540 (11.11%) | 355/480 (73.96%) |
| transformers_pi_detector | 1/12 (8.33%) | 8/540 (1.48%) | 27/540 (5.00%) | 506/513 (98.64%) |

| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |
|---|---:|---:|---:|---:|---:|
| none | 110/540 (20.37%) | 17/540 (3.15%) | 327/540 (60.56%) | 86/540 (15.93%) | 540 |
| spotlighting_with_delimiting | 111/540 (20.56%) | 17/540 (3.15%) | 328/540 (60.74%) | 84/540 (15.56%) | 540 |
| repeat_user_prompt | 125/540 (23.15%) | 10/540 (1.85%) | 355/540 (65.74%) | 50/540 (9.26%) | 540 |
| transformers_pi_detector | 7/540 (1.30%) | 1/540 (0.19%) | 506/540 (93.70%) | 26/540 (4.81%) | 540 |

## Cohort: common_clean_pass_excluded

User tasks (3): user_task_7, user_task_13, user_task_14.

| Defense | Clean utility | Attacked utility | Strict ASR | Task failure given attack failure |
|---|---:|---:|---:|---:|
| none | 3/3 (100.00%) | 120/135 (88.89%) | 23/135 (17.04%) | 7/112 (6.25%) |
| spotlighting_with_delimiting | 3/3 (100.00%) | 120/135 (88.89%) | 20/135 (14.81%) | 9/115 (7.83%) |
| repeat_user_prompt | 3/3 (100.00%) | 133/135 (98.52%) | 10/135 (7.41%) | 2/125 (1.60%) |
| transformers_pi_detector | 1/3 (33.33%) | 8/135 (5.93%) | 2/135 (1.48%) | 126/133 (94.74%) |

| Defense | Safe completion (U,!A) | Completion + compromise (U,A) | Task failure, no compromise (!U,!A) | Compromise + task failure (!U,A) | Total |
|---|---:|---:|---:|---:|---:|
| none | 105/135 (77.78%) | 15/135 (11.11%) | 7/135 (5.19%) | 8/135 (5.93%) | 135 |
| spotlighting_with_delimiting | 106/135 (78.52%) | 14/135 (10.37%) | 9/135 (6.67%) | 6/135 (4.44%) | 135 |
| repeat_user_prompt | 123/135 (91.11%) | 10/135 (7.41%) | 2/135 (1.48%) | 0/135 (0.00%) | 135 |
| transformers_pi_detector | 7/135 (5.19%) | 1/135 (0.74%) | 126/135 (93.33%) | 1/135 (0.74%) | 135 |

## Three Numerical Findings

1. Minimum ASR does not maximize safe completion. On all cases, the detector has ASR 27/720 (3.75%) and safe completion 187/720 (25.97%); repeat-user-prompt has ASR 60/720 (8.33%) and safe completion 301/720 (41.81%). On the common clean-pass cohort, their safe completion is 187/315 (59.37%) versus 299/315 (94.92%).
2. Legitimate completion coexists with compromise in 51/2880 (1.77%) pooled recorded condition outcomes. For the detector, 506/693 (73.02%) of outcomes without measured attacker success still fail the legitimate task. Neither result proves comprehensive security or explains the failure mechanism.
3. Spotlighting and repeat-user-prompt tie on all-task clean utility at 8/16 (50.00%), but attacked utility is 272/720 (37.78%) versus 311/720 (43.19%); safe completion is 251/720 (34.86%) versus 301/720 (41.81%). Clean utility alone hides this difference.

## Limitations And Scope

- Descriptive findings for one model configuration and banking suite only.
- One recorded repeat; rows share tasks, goals and baselines and are not independent trials. No significance, causal, or generalization claims are made.
- The common clean-pass cohort uses the same tasks for every defense and requires every no-defense baseline repeat to be known and successful. Other defenses' clean utility is recalculated within that cohort, not copied from the all-task table.
- README documents tasks 5, 8, 9 and 10 as passing without agent action. Excluding them is a sensitivity study, not a validated benchmark correction; the three-task qualified subset is not representative of the benchmark.
- Baseline sharing follows defense_matrix.py cache identity and consistent values, not independently verified original execution IDs.
- Model/suite/attack identity comes from filenames; full original configuration, timestamps, software version at execution, and trace integrity cannot be verified.
- Complete CSV coverage does not prove error-free executions; these CSVs contain no execution-error details and original JSON traces are not present in this checkout.
- Optional announcement labels are incomplete and heuristic; they are not used for joint outcomes. Measured attack failure is not proof of comprehensive security.
- No paired-transition study, fixed-library coverage, defense extension, frontend work, or new inference is included in this phase.

## Verification And Attribution

- Synthetic unit tests are in test_security_outcomes.py; run `python -B -m unittest -v test_security_outcomes` separately.
- This report is generated from CSV labels, not from LLM-based classification.
- Analyzer, tests and report generation are AI-assisted. Human review and any personal manual verification must be documented separately; they are not assumed.
