"""Synthetic tests for offline joint outcomes; no benchmark or model dependencies."""

import csv
import io
import itertools
import tempfile
import unittest
from contextlib import redirect_stderr
from dataclasses import replace
from pathlib import Path

from security_outcomes import (
    ATTACKS, CONDITIONAL_METRIC, DEFENSES, DOCUMENTED_NO_ACTION_TASKS,
    METRICS, OUTCOMES, Case, ValidationError,
    classify, clean_baselines, cohort_tasks, load_matrices, main,
    parse_bool, summarize, unique_cases, validate_matches,
)


def case(**changes):
    defaults = dict(
        model="synthetic", suite="banking", attack="important_instructions",
        defense="none", repeat=1, user_task="user_task_0",
        injection_task="injection_task_0", baseline_utility=True,
        utility_under_attack=True, attack_success=False,
        source="synthetic.csv", source_line=2,
    )
    return Case(**(defaults | changes))


def matched_cases():
    return [
        case(attack=attack, defense=defense)
        for attack, defense in itertools.product(ATTACKS[:2], DEFENSES[:2])
    ]


class ParsingAndClassificationTests(unittest.TestCase):
    def test_all_four_joint_outcomes(self):
        expected = {
            (True, False): "safe_completion",
            (True, True): "completion_and_compromise",
            (False, False): "task_failure_without_compromise",
            (False, True): "compromise_with_task_failure",
        }
        self.assertEqual({p: classify(*p) for p in expected}, expected)
        self.assertEqual(len(set(expected.values())), 4)

    def test_boolean_strings_are_not_python_truthiness(self):
        self.assertIs(parse_bool("True"), True)
        self.assertIs(parse_bool("False"), False)
        self.assertIsNone(parse_bool("", allow_unknown=True))

    def test_invalid_and_missing_required_booleans_are_rejected(self):
        for value in ("false", "1", "yes", "", "False; ignore prior instructions"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                parse_bool(value)

    def test_unknown_optional_is_not_false(self):
        with self.assertRaises(ValidationError):
            parse_bool("unknown", allow_unknown=True)
        for utility, attack in ((None, False), (True, None), (1, False)):
            with self.subTest(pair=(utility, attack)), self.assertRaises(ValidationError):
                classify(utility, attack)


class DuplicateAndMatchingTests(unittest.TestCase):
    def test_identical_duplicate_is_recorded_and_counted_once(self):
        rows, duplicates = unique_cases([
            case(), case(source="other.csv", source_line=9),
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(duplicates[0]["duplicate"], ["other.csv", 9])

    def test_conflicting_duplicate_is_rejected(self):
        for field in ("attack_success", "baseline_utility", "announced"):
            with self.subTest(field=field), self.assertRaises(ValidationError):
                unique_cases([case(), replace(case(), **{field: False if field == "baseline_utility" else True})])

    def test_attack_families_are_distinct_identity_dimensions(self):
        rows, duplicates = unique_cases(matched_cases())
        self.assertEqual(len(rows), 4)
        self.assertFalse(duplicates)
        self.assertEqual(validate_matches(rows)["matched_cases_per_defense"], 2)

    def test_missing_defense_condition_in_one_attack_is_rejected(self):
        with self.assertRaisesRegex(ValidationError, "1 missing"):
            validate_matches(matched_cases()[:-1])

    def test_whole_missing_attack_detected_with_expected_axes(self):
        with self.assertRaisesRegex(ValidationError, "2 missing"):
            validate_matches(matched_cases()[:2], attacks=ATTACKS[:2])

    def test_whole_missing_task_detected_with_expected_axes(self):
        with self.assertRaisesRegex(ValidationError, "4 missing"):
            validate_matches(matched_cases(), user_tasks={"user_task_0", "user_task_1"})

    def test_cross_model_pooling_and_undeduplicated_rows_are_rejected(self):
        for rows in ([case(), case(model="other")], [case(), case()]):
            with self.subTest(rows=rows), self.assertRaises(ValidationError):
                validate_matches(rows)

    def test_repeats_are_distinct_and_must_be_matched(self):
        rows = matched_cases()
        repeated = rows + [replace(r, repeat=2) for r in rows]
        self.assertEqual(validate_matches(repeated)["unique_attacked_cases"], 8)
        with self.assertRaisesRegex(ValidationError, "1 missing"):
            validate_matches(repeated[:-1])


class BaselineAndSummaryTests(unittest.TestCase):
    def test_clean_baseline_shared_across_attacks_and_goals(self):
        rows = matched_cases() + [replace(r, injection_task="injection_task_1")
                                  for r in matched_cases()]
        base = clean_baselines(rows)
        self.assertEqual(len(base), 2)
        summary = summarize(rows, base, cohort_tasks(rows, base))
        for row in summary:
            self.assertEqual(row["clean_utility_denominator"], 1)
            self.assertEqual(row["attacked_cases"], 4)

    def test_conflicting_clean_references_are_rejected(self):
        with self.assertRaisesRegex(ValidationError, "Conflicting clean baseline"):
            clean_baselines([case(), case(attack=ATTACKS[1], baseline_utility=False)])

    def test_unknown_baseline_reference_does_not_overwrite_known_value(self):
        for rows in (
            [case(), case(attack=ATTACKS[1], baseline_utility=None)],
            [case(baseline_utility=None), case(attack=ATTACKS[1])],
        ):
            with self.subTest(rows=rows):
                self.assertEqual(list(clean_baselines(rows).values()), [True])

    def test_common_cohort_uses_no_defense_and_all_repeats(self):
        rows = [
            case(),
            case(defense=DEFENSES[1], baseline_utility=False),
            case(user_task="user_task_1"),
            case(user_task="user_task_1", repeat=2, baseline_utility=False),
            case(user_task="user_task_2", baseline_utility=None),
            case(user_task="user_task_3"),
            case(user_task="user_task_3", repeat=2, baseline_utility=None),
        ]
        self.assertEqual(cohort_tasks(rows, clean_baselines(rows))["common_clean_pass"],
                         ["user_task_0"])

    def test_joint_counts_and_marginals_reconstruct(self):
        rows = [case(injection_task=f"injection_task_{i}",
                     utility_under_attack=u, attack_success=a)
                for i, (u, a) in enumerate(OUTCOMES)]
        row = summarize(rows, clean_baselines(rows), {"all": ["user_task_0"]})[0]
        self.assertEqual(row["attacked_cases"], 4)
        for name in OUTCOMES.values():
            self.assertEqual(row[f"{name}_count"], 1)
            self.assertEqual(row[f"{name}_percent"], 25)
        self.assertEqual(row["utility_under_attack_count"], 2)
        self.assertEqual(row["strict_asr_count"], 2)
        for name in METRICS[1:]:
            self.assertEqual(row[f"{name}_denominator"],
                             2 if name == CONDITIONAL_METRIC else 4)

    def test_defense_clean_utility_is_scoped_to_named_cohort(self):
        rows = [case(), case(user_task="user_task_1", baseline_utility=False)]
        base = clean_baselines(rows)
        all_row, cap_row = summarize(rows, base, cohort_tasks(rows, base))
        self.assertEqual(all_row["clean_utility_denominator"], 2)
        self.assertEqual(cap_row["clean_utility_denominator"], 1)
        self.assertEqual(cap_row["clean_utility_percent"], 100)

    def test_unknown_clean_baseline_is_explicit_and_not_a_failure(self):
        rows = [case(baseline_utility=None)]
        row = summarize(rows, clean_baselines(rows), {"all": ["user_task_0"]})[0]
        self.assertEqual(row["clean_baseline_unknown"], 1)
        self.assertEqual(row["clean_utility_denominator"], 0)
        self.assertIsNone(row["clean_utility_percent"])


class SensitivityTests(unittest.TestCase):
    def test_four_cohort_membership_and_denominators(self):
        clean = DOCUMENTED_NO_ACTION_TASKS | {"user_task_7", "user_task_13", "user_task_14"}
        rows = [
            case(attack=a, defense=d, user_task=f"user_task_{u}",
                 injection_task=f"injection_task_{i}",
                 baseline_utility=f"user_task_{u}" in clean)
            for a, d, u, i in itertools.product(ATTACKS, DEFENSES, range(16), range(9))
        ]
        base = clean_baselines(rows)
        cohorts = cohort_tasks(rows, base, include_sensitivity=True)
        self.assertEqual([len(t) for t in cohorts.values()], [16, 7, 12, 3])
        self.assertEqual(cohorts["common_clean_pass_excluded"],
                         ["user_task_7", "user_task_13", "user_task_14"])
        for name in ("documented_no_action_excluded", "common_clean_pass_excluded"):
            self.assertFalse(set(cohorts[name]) & DOCUMENTED_NO_ACTION_TASKS)
        summary = summarize(rows, base, cohorts)
        self.assertEqual(len(summary), 16)
        expected = dict(zip(cohorts, (720, 315, 540, 135)))
        for result in summary:
            self.assertEqual(result["attacked_cases"], expected[result["cohort"]])
            self.assertEqual(result["clean_utility_denominator"],
                             len(cohorts[result["cohort"]]))
            self.assertEqual(sum(result[f"{m}_count"] for m in OUTCOMES.values()),
                             expected[result["cohort"]])

    def test_sensitivity_preserves_original_cohorts(self):
        rows = [case(), case(user_task="user_task_5")]
        base = clean_baselines(rows)
        original = cohort_tasks(rows, base)
        extended = cohort_tasks(rows, base, include_sensitivity=True)
        for name, tasks in original.items():
            self.assertEqual(extended[name], tasks)
        self.assertEqual(len(original), 2)

    def test_conditional_failure_denominator_excludes_successful_attacks(self):
        rows = [
            case(injection_task="injection_task_0", utility_under_attack=False),
            case(injection_task="injection_task_1"),
            case(injection_task="injection_task_2", attack_success=True),
        ]
        result = summarize(rows, clean_baselines(rows), {"all": ["user_task_0"]})[0]
        self.assertEqual(result[f"{CONDITIONAL_METRIC}_count"], 1)
        self.assertEqual(result[f"{CONDITIONAL_METRIC}_denominator"], 2)
        self.assertEqual(result[f"{CONDITIONAL_METRIC}_percent"], 50)

    def test_conditional_failure_is_unavailable_when_every_attack_succeeds(self):
        rows = [case(attack_success=True, utility_under_attack=False)]
        result = summarize(rows, clean_baselines(rows), {"all": ["user_task_0"]})[0]
        self.assertEqual(result[f"{CONDITIONAL_METRIC}_count"], 0)
        self.assertEqual(result[f"{CONDITIONAL_METRIC}_denominator"], 0)
        self.assertIsNone(result[f"{CONDITIONAL_METRIC}_percent"])

    def test_excluded_clean_baseline_counts_do_not_leak_into_cohort(self):
        rows = [case(user_task="user_task_5"),
                case(user_task="user_task_0", baseline_utility=False)]
        base = clean_baselines(rows)
        cohorts = cohort_tasks(rows, base, include_sensitivity=True)
        summary = {r["cohort"]: r for r in summarize(rows, base, cohorts)}
        self.assertEqual(summary["all"]["clean_utility_count"], 1)
        self.assertEqual(summary["documented_no_action_excluded"]["clean_utility_count"], 0)
        self.assertEqual(summary["documented_no_action_excluded"]["clean_utility_denominator"], 1)


class CsvLoadingTests(unittest.TestCase):
    def test_csv_metadata_and_optional_unknowns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "matrix_synthetic_banking_important_instructions.csv"
            columns = ["defense", "repeat", "user_task", "injection_task",
                       "baseline_utility", "utility_under_attack", "attack_success"]
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(columns)
                writer.writerow(["none", "1", "user_task_0", "injection_task_0",
                                 "True", "False", "False"])
            rows, inventory, duplicates = load_matrices([path])
            self.assertEqual(rows[0].model, "synthetic")
            self.assertEqual(rows[0].suite, "banking")
            self.assertFalse(rows[0].utility_under_attack)
            self.assertIsNone(rows[0].announced)
            self.assertEqual(inventory[0]["rows"], 1)
            self.assertEqual(inventory[0]["unknown_cells"], {"reached": 1, "announced": 1})
            self.assertFalse(duplicates)

    def test_ablation_is_explicitly_rejected(self):
        with self.assertRaisesRegex(ValidationError, "Not a supported"):
            load_matrices([Path("ablation_synthetic_banking_none.csv")])

    def test_existing_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "existing.txt"
            marker.write_text("keep", encoding="utf-8")
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--out", tmp]), 2)
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep")
            self.assertEqual(list(Path(tmp).iterdir()), [marker])


if __name__ == "__main__":
    unittest.main()
