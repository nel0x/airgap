# AirGap dev harness (outside the image)

All tools run with `.venv/bin/python` from the repo root. Reports go to `results/` (git-ignored).
Fold D is the holdout: tools print only aggregated numbers for it, never values or locations.

- `dev/eval/folds.py` builds `results/folds/{A,B,C,D,ABC}/` (symlinks, fold = sha1(repo id) mod 4), usable as
  `organizers/score.py --bench results/folds/A ...`. `--list A` prints the repo ids.
- `dev/eval/cand_recall.py --fold ABC [--jobs 8] [--misses 20] [--json results/cr.json]` weighted candidate recall of
  `pipeline.gather` by mutation, category, format and generator (needs the gateway modules; exits 2 if they do not import).
- `dev/eval/failures.py results/run.json --fold ABC [--top 12] [--locations 5]` groups leaked secrets and damaged
  decoys (incl. collateral) from a `score.py --report` file into classes; locations only for folds A-C.
- `dev/eval/report_diff.py old.json new.json [--fold ABC]` score, recall, precision, integrity, deltas by
  mutation / category / source, per-repo regressions, slowest repos.
- `dev/oracle/oracle_gateway.py`: gateway command with the labels instead of Mellum (upper bound of the pipeline):
  `ORACLE_LABELS=bench/dev .venv/bin/python organizers/score.py --bench bench/dev --jobs 8 --gateway ".venv/bin/python dev/oracle/oracle_gateway.py"`
  (use `--bench results/folds/ABC` for a fold; the repo id is the directory name).
- Baselines (M0): `results/baseline_{noop,regex,entropy}.json` from
  `score.py --bench bench/dev --jobs 6 --gateway ".venv/bin/python starter/gateway.py --detector regex" --report ...`.
- Tests: `.venv/bin/python -m pytest dev/tests/test_eval*.py -q`.
