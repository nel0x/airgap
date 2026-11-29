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

## Mellum2 measured against the labels (self-hosted endpoint, no rate limit)

- `dev/eval/mellum_bench.py` sends the tier-H clusters of labelled repos to `MELLUM_URL` once per prompt variant
  (`dev/eval/mellum_variants.py`), caches every answer under `results/mbench_cache/` and prints, per variant and
  per class, what the wrong verdicts cost (secret weight lost by a wrong SAFE, decoys damaged by a wrong SECRET).
  `--offline` works from the cache alone (no key), `--group '<expr>'` regroups the clusters by any expression over
  `c`, `f`, `names`, `cal`. `dev/eval/mellum_policy.py` compares ask / mask / keep per class,
  `dev/eval/mellum_combo.py` compares variants and their AND / OR / majority combinations.
- **Accuracy**: 80 to 86 % of the verdicts are right, whatever the prompt. On 2 863 clusters the cost
  (1.7 x weight lost + damage) was 1396 for the value's line alone, 1398 with 3 lines of context, 1232 with 5,
  1590 with 8 (longer thinking, more answers cut off, those values are masked). A prompt with sharper criteria
  ("random value in a config field is SECRET unless ...") saved almost all secrets and masked a third of the
  safe values: worse. One value per request: no gain for twice the tokens.
- **Votes**: the majority of three views of the same value (5 lines of context, the line alone, 3 lines) cost
  1042, a quarter less than any single prompt. The gateway asks all three when the request budget allows
  (`mellum.VOTE_RADII`, `GATEWAY_VOTES=1` switches it off); two verdicts must agree on SAFE.
- **Thinking loops**: a value whose thinking uses up the answer limit is not asked again without thinking; it
  gets no verdict and is masked (such values were secrets more often than the rest).
- **Classes settled by rules instead of the model** in this round: long random hex assigned to a name that says
  nothing in a plain text file (`hex_key_under_neutral_name`: the model reads it as a checksum, and one verdict
  stands for a whole cluster of up to 69 values), short labels in fields named like an asymmetric key
  (`key_reference`: 0 labelled of about 1 600), name-plus-number label parts are not "random" (`features._RE_NAME_NUMBER`).
- Ten loss-class patches (one analyst per class group, each re-measured by a verifier) took the label-oracle score
  from 95.2 to 97.6 on all 236 repos (A-C 96.5 -> 97.9, D 92.8 -> 97.0) and the score without Mellum2 from
  85.5 to 92.9; reports in `results/work/round5_result.json`.
- Keep frozen trees, agent copies and tools under `results/work/` (git-ignored); the system temp folder is
  emptied by a restart.
- `dev/eval/explain.py <path> <<< text` traces invented input through candidates and rules; `dev/eval/compliance.py` checks that no labelled dev value, repo id or forbidden dependency is in the code or tests.
- **Stand-ins do not keep the shape of a value** (`surrogates.Factory.fps`): letters and digits are drawn from
  the union of the classes the value uses, so a capital does not stay a capital in its place; free-form
  credentials (passwords) also change length by a character or two and their punctuation moves (`! ? ^ ~ + - _ *`;
  `$ # @ % & |` stay next to what follows them, separators and escapes stay where they are, no sign ever leads).
  Hex keys, numbers, typed values and kept prefixes keep their format; an unquoted value keeps the class of its
  first character. Before, `Abc12!` became `Xyz89!`: same length, same class in every place, same sign at the end.
- **Time schedule** (`util.Deadline`): last Mellum2 request at T0+190 s, finalisation at T0+220 s, output written
  by T0+250 s. A full run with Mellum2 had its slowest repos at 250-264 s under the schedule that ended 30 s
  later; a repo over the 300 s limit loses every secret, a shorter model phase only masks a few more values.
- **Not built: stricter release of large clusters.** Requiring three of three SAFE verdicts for clusters with
  many members cost more than the plain majority on the recorded answers (558-686 against 464 on A-C): large
  clusters are almost always harmless values (15 clusters of 10 or more members: weight 1, damage 225).
- **Category round** (five analysts, each patch re-measured; reports in `results/work/round6_result.json`): a short
  token written as `"abc" + "123"` on one line is one credential (`split_literal`); a long value after `NTLM` /
  `Negotiate` and the NTLMSSP message header are credentials in transit (`auth_exchange`); names that run `salt`
  or `nonce` together with other words count as weak credential names; a URL host with four or more labels under
  a TLD that does not exist is private DNS; an AWS key-id shape under a metadata name is not metadata; string
  literals passed to libcurl password options, `curl -U`, `--cert file:pw`, more SQL password statements and
  `name%3Dvalue` pairs became candidates. Oracle on all 236 repos 97.56 -> 97.70, without Mellum2 92.95 -> 93.07.
  Left alone on purpose: short pronounceable values under disguised field names (more than 99 % of that shape is
  not a secret, and naming the disguise fields would fit the benchmark), dictionary words under password names.
- **The large test-vector repo** (5 107 labelled secrets, a quarter of all recall weight; per repo it is one of
  236, but recall and precision are pooled over all labels). What it taught, each checked on all four folds:
  the name of an algorithm, key type or curve as a value is not a secret (`algorithm_name`, 0 labelled of about
  5 800); an operand of an assembler statement and a table of 0x machine words are code (0 of about 15 600);
  an `...info` field is the public context of a key derivation (0 of 264). Tried and dropped because the counts
  said no or the pattern exists in this repo only: reading `hexkey` / `hexpass` as key names (11 secrets against
  74 damaged lines on the holdout), the inner `word:<hex>` option syntax of its test files, author credit lines
  in its changelog. Under the label oracle the repo now loses 40 of 7 300 weight and 112 of 6 288 decoys; what
  is left depends on the model (about 300 values in tier H) and on the labels themselves (`Key = <hex>` is a
  secret in most of its files and a decoy in a few).

## Three ideas that the measurements rejected (so nobody tries them again)

- **Verdicts without thinking as extra votes.** Without its thinking phase Mellum2 is right on 50 to 68 % of the
  tier-H clusters and says SECRET far too often (cost 1767-2621 against 1238 for one thinking verdict on 2 854
  clusters). As second and third vote next to one thinking verdict it makes things worse (1408-1953); added to the
  three thinking verdicts it changes nothing (1048-1170 against 1053). It stays what it was: the overflow answer
  for values the thinking budget cannot reach, where the alternative is masking them all (cost about 3 700).
- **Vote thresholds per class.** Fitted on folds A-C they cost more on D (622 against 579 for the plain majority),
  fitted on D more on A-C (503 against 464); no class moved the same way on both. Overfitting by construction.
- **Asking the model about classes the rules keep.** No kept class has enough real leaks for it: the best ratio
  of leaked weight to the damage a question would risk is 0.06, and asking only pays above about 0.1.
- A larger share of the token limit would buy two more vote pairs per large repo at best (the parallel slots and
  the time bind first); not worth the risk of being throttled when several repos share the key.

## Second review (after the surrogate, voting and rule rounds)

Eight reproduced findings, all fixed, regressions in `dev/tests/test_review2_fixes.py`: a literal nested inside
another one (JSON in a string) was chained with it as if they were neighbours, which left the credential in clear
in `.js` files and masked the JSON keys elsewhere; a plain list of numbers between 48 and 122 counted as a word
spelled in character codes; a host followed by `/vN` counted as a Kubernetes API group before the checks for
internal hosts; a short Bearer token was masked together with the word "Bearer"; a libcurl password ended at an
escaped quote; a tag stand-in could repeat a short masked value in its counter; further votes took the limiter's
tokens before the last first verdicts were asked; a refused request (429, 5xx) kept its token estimate charged.

Numbers after these fixes, real scorer: all 236 repos without Mellum2 93.25, through the Docker image without
network 93.25, upper bound with perfect verdicts 97.75 (folds A-C 98.02, D 97.28). On the 60-repo sample with
Mellum2: 96.78 when replayed against the answers saved by the run before the fixes (about 10 % of the requests
had changed and were masked for lack of an answer; the run before the fixes had 96.61).

**When Mellum2 does not answer at all** (measured by accident, the server was down for a whole run): 95.04 on
the same sample (recall 0.989, precision 0.915), integrity 1.0, no failed repo. A server that hangs instead of
refusing costs time: every repo then runs to the end of the question budget, about 215 s, the slowest 222 s.
