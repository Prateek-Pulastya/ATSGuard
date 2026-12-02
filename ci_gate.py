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
from pathlib import Path

import atsguard
import benchmark_v2
from attack_corpus import attack_cases
from corpus import clean_resumes
from evaluate_recall import _verdict

FP_SEEDS, FP_N = (7, 123), 1200
MAX_FALSE_POSITIVES = 0      # clean resumes flagged, across all seeds
MIN_INSAMPLE_CAUGHT = 79     # of 80, attack_corpus.py
MIN_HELDOUT_CAUGHT = 12      # of 28, held_out_corpus.json
MAX_FILTERS_ADVANCED = 6     # of 28, simulated filters-only stage on held-out


def main() -> int:
    fp = sum(atsguard.analyze_text(t).verdict != "ALLOW"
             for s in FP_SEEDS for _, t in clean_resumes(FP_N, seed=s))
    attacks = attack_cases()
    insample = sum(_verdict(c) != "ALLOW" for c in attacks)
    held = json.loads(Path("held_out_corpus.json").read_text(encoding="utf-8"))
    heldout = sum(atsguard.analyze_text(c["text"]).verdict != "ALLOW" for c in held)
    abl = benchmark_v2.run_ablation(held, benchmark_v2.SimulatedScreener())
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
    ]
    for name, value, rule, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name:24} {value:>10}   (gate {rule})")
    failed = [c for c in checks if not c[3]]
    print(f"\n{'GATE FAILED' if failed else 'GATE PASSED'}: {len(checks) - len(failed)}/{len(checks)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
