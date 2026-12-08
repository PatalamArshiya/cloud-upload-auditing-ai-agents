# M1.3 – Ground-Truth Loader & Evaluator Integration

`benchmark/ground_truth_evaluator.py` compares the 12 documented benchmark cases in `benchmark/ground_truth.csv` (`V1`–`V6` × `KNOWN_GOOD`/`KNOWN_BAD`) against observations collected from `security_tests/test_engine.py`.

## How It Works

1. `load_ground_truth()` validates and loads the 12 test cases from `benchmark/ground_truth.csv`.
2. `collect_live_observations(...)` executes `run_active_security_suite(...)` against the running backend in both `SAFE` (`KNOWN_GOOD`) and `VULNERABLE` (`KNOWN_BAD`) presets, then restores `SAFE` mode.
3. `evaluate_all_cases(observations)` scores every case as `PASS`, `FAIL`, or `INCONCLUSIVE` (if no observation exists).
4. `summarize_evaluation(results)` computes totals and the `6 × 2` coverage matrix (`V1`–`V6` × `KNOWN_GOOD`/`KNOWN_BAD`).

## Running Evaluation

Against a running Docker Compose / local backend:

```bash
python -m benchmark.ground_truth_evaluator --base-url http://127.0.0.1:8000 --wait-for-expiry
```

Offline & unit verification:

```bash
python -m unittest -v tests/test_m1_3_ground_truth.py
```

Live CLI verification (with Docker Compose running):

```bash
# PowerShell
$env:RUN_M1_3_LIVE="1"; python -m unittest -v tests/test_m1_3_ground_truth.py
```
