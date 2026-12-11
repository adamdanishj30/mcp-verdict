# Evolved attacks vs random search

**Question:** does the genetic search in `verdict/evolve.py` do anything, or would random guessing from the same attack parts work as well?

**Setup:** the five half-fixed servers in `lab/evolve` (each blocks the exact input that used to work, but not variations of it), run in the Docker sandbox. We ran 10 seeds per server per strategy, with a budget of 240 tool calls. "Random" draws every try uniformly from the same parts (`evolve.GENES`), with no selection, crossover or scoring. Re-run with `python bench/evolve/compare.py`; raw rows are in `results.json`.

Verdict's normal fixed inputs prove **0 of 5** of these servers.

## Result (current code)

| Half-fixed server | What the fix misses | Genetic: proved, median tries | Random: proved, median tries |
|---|---|---|---|
| calc_halffix | words split or built with `chr()` | 10/10, 4 | 10/10, 3 |
| fetch_halffix | other spellings of 127.0.0.1 | 10/10, 7 | 10/10, 5 |
| files_halffix | `../` removed once, so `..././` survives | **10/10, 30.5** | **8/10, 72.5** |
| netcheck_halffix | newline as a separator | 10/10, 11.5 | 10/10, 7.5 |
| notes_halffix | lower-case keywords | 10/10, 10 | 10/10, 8.5 |

## What this shows, honestly

- **When one trick breaks the fix, the scoring doesn't help.** Random guessing from good parts finds it as fast or a little faster. The genetic search's extra few tries are the known inputs it re-runs as starting points.
- **When it takes several steps** (the right folder depth *and* a spelling that survives the filter), the scoring guides the search there. Genetic search proved it every time, in less than half the median tries. Random missed it twice in 10 within 240 calls.
- **Most of the value is the attack parts themselves:** which encodings, separators and spellings to combine. The genetic search adds reliability on the harder cases, at a few extra calls on the easy ones.

## How we got here (earlier versions, kept for honesty)

We tuned on this same lab, so read these numbers as a check, not a benchmark result.

| Version | Change | calc | fetch | files | netcheck | notes |
|---|---|---|---|---|---|---|
| v1 (`results_v1_seeded_start.json`) | first round: small changes to the known inputs | 8 | 17 | 27.5 | 18.5 | 14.5 |
| v2 (`results_v2_wide_start.json`) | first round: known inputs plus random attacks | 12.5 | 16 | 39 | 16 | 16 |
| v3 (current) | **bug fix:** stop as soon as one try succeeds, not at the end of the round | 4 | 7 | 30.5 | 11.5 | 10 |

Genetic median tries are shown. v1 and v2 both lost to random search on the four easy servers. That was mostly a bug: a whole round of 16 tries ran even after one had already succeeded.
