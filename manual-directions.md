# Manual directions: A7 label audit

A7 is the one data-quality check that has to be done by a person: rating a sample of the
pipeline's attack/benign labels by hand, so the labeler isn't grading itself. The tool
(`src/backend/labels/audit.py`) already generated the sample; your job is to fill in verdicts and
score it.

## 1. Where the sample already is

A 100-event stratified sample has already been generated for one run:

```
runs/cred-access/experiments/20261211T012051Z-eb0a10/audit.md
runs/cred-access/experiments/20261211T012051Z-eb0a10/audit.jsonl
```

- `audit.md` is for you to read: 100 numbered lines, each showing the label the pipeline assigned
  (attack / benign / uncertain), the basis it used, and the underlying event (process exec,
  network connect, file write, etc. - type, container, command/path/destination).
- `audit.jsonl` is what you actually edit: one JSON object per line, same 100 events, each with a
  blank `"verdict": ""` field, and about 30 of them also have a blank `"verdict2": ""` field (the
  double-rated subset, for inter-rater agreement).

## 2. What to do

For each line in `audit.jsonl`:

1. Read the corresponding line in `audit.md` (same index) to see what event it is and what label
   the pipeline gave it.
2. Decide: is that label correct, given what you can see about the event (which container it ran
   in, what command/path/destination it touched, and whether that fits the attack running at the
   time)? You don't need to inspect the raw telemetry further unless something looks ambiguous.
3. Set that line's `"verdict"` to `"ok"` if the label is correct, or `"wrong"` if it isn't. Leave
   nothing blank - every line needs a verdict.
4. For the lines that also have a `"verdict2"` field (not `null`): fill that in too, independently,
   as if you were a second rater seeing the event fresh (don't just copy `verdict`). This is what
   lets the tool compute inter-rater agreement (Cohen's kappa) on that subset.

`audit.jsonl` is plain JSON Lines - edit it in any text editor, or script it if you'd rather (keep
each line valid JSON; don't reorder or delete lines).

## 3. Score it

Once every line has a `verdict` (and the double-rated subset has `verdict2` too):

```bash
cd /Users/itang/Programming/uiuc_fall_2026/cs563/cyblocks-extension
uv run python -m backend.labels.audit score runs/cred-access/experiments/20261211T012051Z-eb0a10
```

This prints JSON: how many lines were rated, the fraction marked `"ok"` (percent correct), how
many were double-rated, and Cohen's kappa on that double-rated subset.

## 4. If you want a fresh/different sample

The existing sample is from one cred-access run. To generate a new one (a different run, a bigger
sample, a different seed):

```bash
uv run python -m backend.labels.audit sample <run_dir> [--n 100] [--seed 1] [--rater2-share 0.3]
```

This writes a new `audit.jsonl`/`audit.md` into `<run_dir>`, overwriting any existing ones there -
save a copy first if you want to keep the current one.

## 5. Putting it in the paper

The A7 line in `paper.tex` currently says the sample is "generated and queued for the developer,
not yet scored." Once you have a percent-correct and a kappa value, give me those numbers (or the
JSON `score` output) and I'll write them into that sentence.
