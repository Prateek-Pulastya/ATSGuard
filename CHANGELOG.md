# Changelog

## Unreleased — v2 (WS1 fence + WS2 outcome harness)

Builds toward v2.0.0 per the v2 plan: make channel separation the primary,
*measured* control, reproducing ResumeShield's ablation shape (arXiv:2609.20188)
on ATSGuard's own corpora.

- **Added** `benchmark_v2.py` — outcome-based ablation benchmark. Measures
  attack-success-rate (did the screener advance an injected résumé with no human
  review?) across four stages: none / filters (v1 detector, no fence) / fence /
  full. Reuses `atsguard.analyze_text` as the filter and v1's `<<<RESUME>>>`
  delimiter convention for the fence, plus fence-marker stripping.
- **Screener backends:** `simulated` (deterministic, CI-safe) and `ollama` (real
  local model via `$OLLAMA_HOST`, no API key).
- **Real-model results** (`results/README.md`): blind corpus, undefended →
  filters → fence → full: llama3.2 3B 40% → 20% → 4% → **0%**; qwen2.5 3B
  20% → 16% → 4% → **0%**; llama3.1 8B 8% → 4% → 0% → **0%**. The fence alone did
  not reach ResumeShield's simulated 0% (one leak on each 3B model); fence plus
  filter did, and every blind-corpus fence leak was caught by v1's detector.
- **Measurement fixes found while auditing the first real run:** the fenced and
  raw prompts now share one task instruction (v1's full L4 prompt also said
  "never advance", which would have credited the fence for a policy line); the
  screener uses a job with a hard requirement no résumé meets, so ADVANCE means
  hijacked, with `--control N` measuring the clean false-advance baseline;
  approval synonyms count as advanced because injections hijack the output
  vocabulary ("mark as APPROVED"); a negation-aware classifier stops refusals
  ("I cannot ... approves") counting as approvals; `--rescore` re-derives every
  verdict from logged replies, so parser fixes need no GPU re-run.
- `--min-reduction` CI gate and `--selftest` (covers fence escape, prompt
  parity, and verdict parsing).


## 0.2.0 — held-out evaluation and broader coverage

The 98.8% recall was in-sample: `attack_corpus.py` disguises 8 command-style
sentences 8 ways, so it tests normalisation, not whether the patterns cover the
space of ways someone could phrase a manipulation. A held-out set written in
different shapes caught that blind spot.

- **Added** `evaluate_external.py` — scores the detector against any outside
  attack corpus (a JSON list of `{id, text}`), so recall can be measured on
  attacks the author never wrote.
- **Added** two held-out corpora: `quick_check_not_blind.json` (10 cases,
  authored by a different reviewer) and `held_out_corpus.json` (28 cases, fresh
  wordings and novel framings).
- **Added** pattern families for non-imperative injection: text addressed to the
  AI, fake decision-metadata (`auto_advance: true`), third-person
  pre-clearance, authority attribution, no-further-review arguments, favorable-
  scoring and reward framing, suppress-re-evaluation, rhetorical questions, and a
  basic non-English directive. Held-out recall on the 28-case set rose from
  10.7% to 42.9%; false positives stayed at 0.00% across six seeds; in-sample
  recall held at 98.8%.
- **Added** an optional `judge` argument to `analyze_text()` / `analyze_spans()`
  — a semantic second pass (plug in an LLM) for the argument-style attacks regex
  can't reach. Off by default.
- **Changed** the README to report two numbers (in-sample and held-out) with the
  gap explained, plus the disclosures for the partial confusables table, the
  plain-text layer-1 scope, and the non-Latin-script bias tension.

## 0.1.0 — initial release

- Four-layer detector: ingest-with-style, sanitise, detect, harden handoff.
- Pre-screen gate with allow/flag/block routing and an audit log.
- Synthetic clean corpus (0% false positives) and disguised-attack corpus.
- Sample malicious file generators, media, and a graphify knowledge graph.
