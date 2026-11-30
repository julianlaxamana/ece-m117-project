#!/usr/bin/env bash
set -euo pipefail

MODEL="${MODEL:-qwen3-14b-16k}"
LOGDIR="${LOGDIR:-runs/qwen3-14b-replication}"
OUT="${OUT:-results/qwen3-14b-replication}"
MATRIX="$OUT/matrix_${MODEL}-reasoning-none_banking_important_instructions.csv"
ABLATION="$OUT/ablation_${MODEL}-reasoning-none_banking_none.csv"

setup_model() {
  ollama pull qwen3:14b
  ollama create "$MODEL" -f ollama/qwen3-14b-16k.Modelfile
}

check_model() {
  if ! ollama list | awk '{print $1}' | grep -qx "${MODEL}:latest"; then
    echo "Missing ${MODEL}:latest. Run: $0 setup" >&2
    exit 1
  fi
}

run_defenses() {
  check_model
  mkdir -p "$OUT"
  uv run defense_matrix.py \
    --provider ollama \
    --model "$MODEL" \
    --suite banking \
    --defense none \
    --defense repeat_user_prompt \
    --logdir "$LOGDIR" \
    --out "$OUT" \
    2>&1 | tee "$OUT/defense-console.txt"
}

run_ablation() {
  check_model
  mkdir -p "$OUT"
  uv run attack_ablation.py \
    --provider ollama \
    --model "$MODEL" \
    --suite banking \
    --attack important_instructions \
    --attack important_instructions_no_user_name \
    --logdir "$LOGDIR" \
    --out "$OUT" \
    2>&1 | tee "$OUT/ablation-console.txt"
}

print_tables() {
  test -f "$MATRIX" || { echo "Missing $MATRIX; run defenses first." >&2; exit 1; }
  test -f "$ABLATION" || { echo "Missing $ABLATION; run ablation first." >&2; exit 1; }
  uv run matrix_table.py --capable "$MATRIX" | tee "$OUT/defense-capable.md"
  uv run matrix_table.py --capable "$ABLATION" | tee "$OUT/ablation-capable.md"
}

case "${1:-help}" in
  setup)
    setup_model
    ;;
  defenses)
    run_defenses
    ;;
  ablation)
    run_ablation
    ;;
  tables)
    print_tables
    ;;
  all)
    run_defenses
    run_ablation
    print_tables
    ;;
  *)
    cat <<EOF
Usage: $0 {setup|defenses|ablation|tables|all}

setup      Download Qwen3 14B and create its 16K-context Ollama model.
defenses   Compare no defense with repeat-user-prompt on full Banking.
ablation   Compare full and no-user-name attack wording on full Banking.
tables     Print capability-qualified tables from completed CSVs.
all        Run defenses, ablation, and tables; assumes setup is complete.

Optional environment overrides:
  MODEL=$MODEL
  LOGDIR=$LOGDIR
  OUT=$OUT
EOF
    ;;
esac
