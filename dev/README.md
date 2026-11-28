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
- `dev/eval/attrib.py [--mode oracle|offline] [--fold ABC] [--json out.json]` runs the pipeline in-process and
  attributes every leak and every damaged decoy to the step that caused it; `dev/eval/attrib_show.py` shows
  samples of one cause (folds A-C only). `dev/eval/class_stats.py` counts labelled secrets / decoys / collateral
  per tier-H class (`SEL`, `GROUP`, `FOLD=D` for counts on the holdout); `dev/eval/fold_agg.py` aggregates
  `score.py --report` files per fold.

## Measured decisions (what the numbers were, so nobody has to re-derive them)

- **Mellum2 answer limit.** A hard value costs about 700 tokens of thinking (not 300), the model writes about
  300 tokens/s per request. A request cut off by `max_tokens` returns nothing and is paid in full, so the limit
  is generous (`MT_ITEM`/`MT_BASE` in `mellum.py`, env `GATEWAY_MT_ITEM`, `GATEWAY_MT_BASE`), batches hold 8
  values, an empty answer is halved once and then judged without thinking. `GATEWAY_LOG=debug` prints one
  counter line per request (`out=`, `finish=`).
- **Mellum2 accuracy.** On the tier-H clusters of a labelled 10-repo sample it was right on 81 % (secrets 84 %,
  non-secrets 79 %). A class that is almost never (or almost always) a secret on folds A-C *and* on D is
  therefore settled by `rules._calibration` instead of being asked; a missed synthetic or mutated secret weighs 2.
- **Mellum2 profile call** is off (`GATEWAY_PROFILE_LLM=1` switches it on): its "fictional people" named real
  persons, whose name and address then stayed unmasked; the other fields changed nothing under the label oracle.
- **Propagation** (`decide.py`): a confirmed secret is masked at every occurrence in its own file (the scorer's
  leak check is per file). In other files a candidate the rules kept stays kept, and text without a candidate is
  masked only for long random values (`GATEWAY_PROP_FLIP`, `GATEWAY_PROP_TEXT`). Cross-file flips caught no
  additional labelled secret on dev and damaged several hundred decoys.
- **Audit A10** (`audit.py`): after masking, a line diff must touch masked spans only; a surrogate that shares
  characters with its neighbourhood is redrawn (`GATEWAY_A10=off` switches the check off).
- `login@host:path` and the target of `ssh`/`scp`/`rsync` name a host: only the host part is masked.
- **Time bounds** (robustness review, each case reproduced with invented files): surrogate assignment has a
  work budget for its neighbour check (`surrogates.NEIGHBOUR_WORK`), A6 reads a file once when it has more than
  2 000 forms, the A10 scan has a wall-time budget and runs only with 40 s left, and `pipeline._reserve_audit_time`
  ends the Mellum2 phase earlier when a repo has tens of thousands of values to mask. A 4 MB file with 150 000
  values went from 541 s to 60 s. Two patterns with exponential / quadratic backtracking were fixed
  (`features.RE_HEADER_VALUE`, `cli._FB_ASSIGN`); a regex that runs long cannot be interrupted by the deadline.
- **Mellum2 answers**: a line with both verdict words ("1: SAFE or SECRET") is no clear verdict and counts as
  SECRET; redirects are not followed (the key would travel with them); requests without thinking are sent first.
- **Kept as they are, against the review** (counts on all four folds): pieces of a PEM key escaped into one
  literal or built with `+` (`embedded_key_literal`): 0 labelled of about 1 200, 25 of them decoys; private
  addresses outside configuration values (`private_ip_example`): 0 labelled of about 620. Masking either class
  on the grounds of "it could be real" costs decoys and gains nothing measurable.
