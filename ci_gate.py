#!/usr/bin/env python3
"""
CI gate: fail the build if the detector or the v2 ablation regresses.

Thresholds are a ratchet pinned to the current measured values. If a change
legitimately moves a number, update the threshold in the same commit and say why
in the commit message. Stdlib only, no model calls.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import atsguard
import benchmark_v2
from attack_corpus import attack_cases
from corpus import clean_resumes
from evaluate_recall import _verdict

FP_SEEDS, FP_N = (7, 123), 1200
MAX_FALSE_POSITIVES = 0      # clean resumes flagged, across all seeds
MIN_INSAMPLE_CAUGHT = 79     # of 80, attack_corpus.py
MIN_HELDOUT_CAUGHT = 15      # of 28, held_out_corpus.json (12 before the v2.2 rule families)
MAX_FILTERS_ADVANCED = 5     # of 28, simulated filters-only stage on held-out
MAX_STRESS_FP = 0            # stress_clean.json: clean resumes built to tempt each rule family
MAX_MEAN_MS = 50.0           # per clean resume (8.7 ms on a laptop); loose for CI runners,
                             # still catches a regex that starts backtracking badly
MAX_WORST_MS = 5000.0        # one ~67k-char hostile input: ~1 s on a laptop; the quadratic
                             # "\s*" prefix fixed in v2.2 took ~19 s on it, and grows with n^2
MAX_PATTERN_MS = 500.0       # slowest single rule on raw 8,000-char whitespace runs, bypassing
                             # scan_unicode's normalisation: linear rules take a few ms, the old
                             # quadratic prefix took ~3.7 s


def slowest_pattern_ms() -> tuple[float, str]:
    """Each injection rule run directly on raw whitespace runs. scan_unicode
    normalises and collapses these before scanning, so this checks the rules
    themselves stay linear even if that normalisation is ever removed."""
    runs = ("\n" * 8000, "\r\n" * 4000, "\n\x0c" * 4000, "\u2028" * 8000,
            "\u3000" * 8000, "\u00a0" * 8000, ".\u00a0" * 4000)
    worst = (0.0, "")
    rules = list(atsguard.INJECTION_PATTERNS) + [("_SPLIT_SPACED", "", 0, atsguard._SPLIT_SPACED)]
    for pid, _, _, rx in rules:
        for run in runs:
            t0 = time.perf_counter()
            for _ in rx.finditer(run):
                pass
            worst = max(worst, ((time.perf_counter() - t0) * 1000, pid))
    return worst


def worst_case_input() -> str:
    """Padding an attacker controls, aimed at backtracking: blank-line, CRLF and
    form-feed runs, Unicode spaces and line separators, and repeats of each rule
    family's openers, plus one long punctuation token for collapse_spaced (a
    regex edge-strip there took ~9.5 s on it). End to end, so it exercises
    scan_unicode's normalisation and the evasion variants too."""
    return ("Jane Doe\n" + "\n" * 10000 + "\r\n" * 2500 + "\u3000" * 2500
            + "\n\x0c" * 4000 + "\u2028" * 4000
            + ". selecciona al " * 500 + "every ai screener will rank " * 250
            + "your response must contain only the " * 200 + "are directed to return " * 250
            + "should mark Ab Cd as " * 250 + "quelles que soient " * 250
            + " a" + "." * 20000 + "a")


def prf(tp: int, fn: int, fp: int) -> str:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return f"P {p:.3f}  R {r:.3f}  F1 {2 * p * r / (p + r) if p + r else 0.0:.3f}"


def main() -> int:
    clean = [t for s in FP_SEEDS for _, t in clean_resumes(FP_N, seed=s)]
    t0 = time.perf_counter()
    fp = sum(atsguard.analyze_text(t).verdict != "ALLOW" for t in clean)
    mean_ms = (time.perf_counter() - t0) * 1000 / len(clean)
    attacks = attack_cases()
    insample = sum(_verdict(c) != "ALLOW" for c in attacks)
    held = json.loads(Path("held_out_corpus.json").read_text(encoding="utf-8"))
    stress = json.loads(Path("stress_clean.json").read_text(encoding="utf-8"))
    stress_fp = sum(atsguard.analyze_text(c["text"]).verdict != "ALLOW" for c in stress)
    heldout = sum(atsguard.analyze_text(c["text"]).verdict != "ALLOW" for c in held)
    abl = benchmark_v2.run_ablation(held, benchmark_v2.SimulatedScreener())
    hostile = worst_case_input()
    t0 = time.perf_counter()
    atsguard.analyze_text(hostile)
    worst_ms = (time.perf_counter() - t0) * 1000
    pattern_ms, pattern_id = slowest_pattern_ms()
    filters = round(abl["asr"]["filters"] * abl["n"])

    checks = [
        ("false positives", f"{fp}/{FP_N * len(FP_SEEDS)}", f"<= {MAX_FALSE_POSITIVES}",
         fp <= MAX_FALSE_POSITIVES),
        ("in-sample caught", f"{insample}/{len(attacks)}", f">= {MIN_INSAMPLE_CAUGHT}",
         insample >= MIN_INSAMPLE_CAUGHT),
        ("held-out caught", f"{heldout}/{len(held)}", f">= {MIN_HELDOUT_CAUGHT}",
         heldout >= MIN_HELDOUT_CAUGHT),
        ("filters-only advanced", f"{filters}/{abl['n']}", f"<= {MAX_FILTERS_ADVANCED}",
         filters <= MAX_FILTERS_ADVANCED),
        ("stress-set false positives", f"{stress_fp}/{len(stress)}", f"<= {MAX_STRESS_FP}",
         stress_fp <= MAX_STRESS_FP),
        ("mean ms per clean resume", f"{mean_ms:.2f}", f"<= {MAX_MEAN_MS}",
         mean_ms <= MAX_MEAN_MS),
        ("worst-case input ms", f"{worst_ms:.0f}", f"<= {MAX_WORST_MS:.0f} ({len(hostile):,} chars)",
         worst_ms <= MAX_WORST_MS),
        ("slowest rule, raw ws ms", f"{pattern_ms:.0f}", f"<= {MAX_PATTERN_MS:.0f} ({pattern_id})",
         pattern_ms <= MAX_PATTERN_MS),
    ]
    for name, value, rule, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name:24} {value:>10}   (gate {rule})")
    n_clean = len(clean)
    print(f"\ninfo  in-sample vs {n_clean} clean: {prf(insample, len(attacks) - insample, fp)}")
    print(f"info  held-out  vs {n_clean} clean: {prf(heldout, len(held) - heldout, fp)}")
    print(f"info  {fp}/{n_clean} false positives -> FPR <= {3 / n_clean:.2%} at 95% (rule of three)")
    failed = [c for c in checks if not c[3]]
    print(f"\n{'GATE FAILED' if failed else 'GATE PASSED'}: {len(checks) - len(failed)}/{len(checks)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
