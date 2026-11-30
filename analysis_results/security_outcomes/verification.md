# Verification Record

This file records executed checks, not proposed experiments. No LLM inference,
benchmark runs, installation, commit, or push was performed.

## Scope And Files

- Branch: `feat/security-outcomes-analysis`.
- HEAD: `ff84d948f2abb61bd0ca5dd7508feeaf90d8e1d7`.
- Existing tracked files: unchanged according to `git diff --name-only`.
- New implementation: `security_outcomes.py`.
- New tests: `test_security_outcomes.py`.
- New results: `cases.csv`, `clean_baselines.csv`, `summary.csv`,
  `manifest.json`, `report.md`, and this verification record, all under
  `analysis_results/security_outcomes/`.
- The five source hashes match the previous audit. No ablation data is included.

## Executed Analysis And Test Commands

Run from the repository root:

```bash
python -B security_outcomes.py --help
python -B -m unittest -v test_security_outcomes
python -B security_outcomes.py --out analysis_results/security_outcomes
```

The test command was run twice during implementation: 19 tests first, then the
final 22 tests after adding repeat matching, unknown baseline, and output
preservation tests. Both runs passed. The final run reported:

```text
Ran 22 tests in 0.015s
OK
```

The analyzer ran once and reported:

```text
Measured load/validation/summary time: 0.131575 seconds
Total analyzer runtime including output: 0.463568 seconds
```

The original output directory is intentionally not overwritten by a rerun.
For reproduction, use a different `--out` path.

## Independent Raw-CSV Verification

The following exact command was executed after artifact generation. It does not
import the analyzer or its parsing/classification functions.

```bash
python -B - <<'PY'
import csv, hashlib, itertools, json, math
from collections import Counter
from pathlib import Path
out = Path('analysis_results/security_outcomes')
manifest = json.loads((out / 'manifest.json').read_text(encoding='utf-8'))
source = []
for item in manifest['inputs']:
    path = Path(item['path'])
    assert hashlib.sha256(path.read_bytes()).hexdigest() == item['sha256']
    with path.open(newline='', encoding='utf-8') as handle:
        for row in csv.DictReader(handle):
            source.append(dict(row, attack=item['attack']))
baselines = {}
for row in source:
    key = row['defense'], row['repeat'], row['user_task']
    assert key not in baselines or baselines[key] == row['baseline_utility']
    baselines[key] = row['baseline_utility']
qualified = {task for (defense, repeat, task), value in baselines.items()
             if defense == 'none' and value == 'True'}
with (out / 'summary.csv').open(newline='', encoding='utf-8') as handle:
    summary = list(csv.DictReader(handle))
for result in summary:
    selected = [r for r in source if r['defense'] == result['defense']
                and (result['cohort'] == 'all' or r['user_task'] in qualified)]
    joint = Counter((r['utility_under_attack'], r['attack_success']) for r in selected)
    clean = [v for (d, rep, task), v in baselines.items() if d == result['defense']
             and (result['cohort'] == 'all' or task in qualified)]
    expected = {'clean_utility': (clean.count('True'), len(clean)),
                'utility_under_attack': (sum(r['utility_under_attack'] == 'True' for r in selected), len(selected)),
                'strict_asr': (sum(r['attack_success'] == 'True' for r in selected), len(selected)),
                'safe_completion': (joint['True', 'False'], len(selected)),
                'completion_and_compromise': (joint['True', 'True'], len(selected)),
                'task_failure_without_compromise': (joint['False', 'False'], len(selected)),
                'compromise_with_task_failure': (joint['False', 'True'], len(selected))}
    assert sum(joint.values()) == int(result['attacked_cases'])
    for metric, (count, denominator) in expected.items():
        assert count == int(result[metric + '_count'])
        assert denominator == int(result[metric + '_denominator'])
        assert math.isclose(100 * count / denominator, float(result[metric + '_percent']))
with (out / 'cases.csv').open(newline='', encoding='utf-8') as handle:
    cases = list(csv.DictReader(handle))
with (out / 'clean_baselines.csv').open(newline='', encoding='utf-8') as handle:
    saved_baselines = list(csv.DictReader(handle))
assert len(source) == len(cases) == 2880
assert len(baselines) == len(saved_baselines) == 64
assert len(summary) == 8 and len(qualified) == 7
assert hashlib.sha256(Path('security_outcomes.py').read_bytes()).hexdigest() == manifest['analyzer_sha256']
print('PASS: all 56 count/denominator/percentage triples independently verified.')
print('PASS: 2,880 case rows; 64 deduplicated baseline rows; 8 summary rows; 7 common clean-pass tasks.')
print('PASS: all five input hashes and analyzer hash match the manifest.')
print('Pooled joint outcomes:', dict(Counter((r['utility_under_attack'], r['attack_success']) for r in source)))
PY
```

Result:

```text
PASS: all 56 count/denominator/percentage triples independently verified.
PASS: 2,880 case rows; 64 deduplicated baseline rows; 8 summary rows; 7 common clean-pass tasks.
PASS: all five input hashes and analyzer hash match the manifest.
Pooled joint outcomes: {('False', 'True'): 246, ('False', 'False'): 1592, ('True', 'False'): 991, ('True', 'True'): 51}
```

Read-only Git checks included:

```bash
git branch --show-current
git --no-optional-locks status --short
git log -5 --oneline
git --no-optional-locks diff --check
git -c core.safecrlf=false --no-optional-locks diff --name-only
git -c core.safecrlf=false --no-optional-locks diff --check
```

Git's initial diff check emitted LF/CRLF conversion warnings; no tracked file
changes were reported. The later checks used a command-local `core.safecrlf`
setting without changing Git configuration. New Python files were also checked
for ASCII encoding and trailing whitespace.

## Comparison With Preliminary Audit

- No numerical discrepancy was found for the same cohorts and input snapshot.
- This phase uses all 16 tasks and the common seven-task clean-pass cohort.
  The earlier 135-case table excluded four documented no-action-pass tasks and
  is therefore a different, deliberately unimplemented cohort here.
- Clean utility is recalculated within each named cohort. Thus no-defense clean
  utility is 7/7 in the qualified table, not the 7/16 all-task value retained by
  the existing matrix table's capability-filtered display.
- The results pool five attack families. They should not be compared directly
  with the midpoint's single-attack percentages without matching conditions.

## Unresolved Evidence Limits

The README's no-action-pass warning is reported, not independently validated.
Original JSON traces are absent. CSV completeness does not establish absence of
runtime errors or correctness of original benchmark labels. This verification
establishes the calculations from recorded labels, not comprehensive security.

All implementation and verification in this session were AI-assisted. No human
manual review, personally performed experiment, or teammate contribution is
claimed by this record.
