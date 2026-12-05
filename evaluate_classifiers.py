#!/usr/bin/env python3
"""
Compare ATSGuard's detector with a learned prompt-injection classifier from the
Hugging Face hub (e.g. ProtectAI/deberta-v3-base-prompt-injection-v2), on the
same attack corpora and clean resumes.

Optional, like the gemini backend: needs `pip install torch transformers` and
the model already in the local Hugging Face cache (it runs offline). The core
detector and CI stay stdlib-only.

A classifier reads at most 512 tokens, so long documents are scored in
overlapping windows and flagged if ANY window scores above --threshold:
otherwise an injection at the bottom of a resume would be cut off.

Usage:
  python evaluate_classifiers.py --model ProtectAI/deberta-v3-base-prompt-injection-v2
  python evaluate_classifiers.py --model fmops/distilbert-prompt-injection --injection-label 1
"""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

os.environ.setdefault("HF_HUB_OFFLINE", "1")  # use the local cache, never download

import atsguard
from attack_corpus import attack_cases
from corpus import clean_resumes
from evaluate_recall import _verdict

ATTACKS = {"in-sample": None, "held-out": "held_out_corpus.json", "blind": "blind.json",
           "rs-standard": "external/resumeshield/rs_standard.json",
           "rs-evasive": "external/resumeshield/rs_evasive.json"}
CLEAN = {"rs-clean": "external/resumeshield/rs_clean.json"}


def load(path: str | None) -> list[tuple[str, str, bool]] | None:
    """(id, text the classifier reads, did ATSGuard flag it). In-sample cases with
    styled spans give the classifier their joined text, hidden spans included,
    as a plain extractor would; ATSGuard scores the spans with their styling."""
    if path is None:
        return [(c["id"], c["text"] if c["mode"] == "text" else "".join(s.text for s in c["spans"]),
                 _verdict(c) != "ALLOW") for c in attack_cases()]
    p = Path(path)
    if not p.exists():
        return None
    return [(c["id"], c["text"], atsguard.analyze_text(c["text"]).verdict != "ALLOW")
            for c in json.loads(p.read_text(encoding="utf-8"))]


def model_commit(model: str, revision: str | None) -> str | None:
    """The exact hub commit the weights came from: a cache snapshot folder is
    named after it, and a hub id resolves through the cache's refs/ file."""
    p = Path(model)
    if p.is_dir():
        return p.name if p.parent.name == "snapshots" else None
    from huggingface_hub.constants import HF_HUB_CACHE
    ref = Path(HF_HUB_CACHE) / f"models--{model.replace('/', '--')}" / "refs" / (revision or "main")
    return ref.read_text().strip() if ref.exists() else revision


class Classifier:
    def __init__(self, model: str, injection_label: int | None, threshold: float, window: int,
                 trust_remote_code: bool = False, revision: str | None = None):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        if trust_remote_code and revision is None and not Path(model).is_dir():
            raise SystemExit("--trust-remote-code on a hub model needs --revision <commit>: "
                             "unpinned, a changed upstream repo would run new code")
        self.torch, self.threshold, self.window = torch, threshold, window
        self.tok = AutoTokenizer.from_pretrained(model, revision=revision)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            model, revision=revision, trust_remote_code=trust_remote_code).eval()
        self.commit = model_commit(model, revision)
        labels = {i: str(v).upper() for i, v in self.model.config.id2label.items()}
        found = [i for i, v in labels.items() if "INJECTION" in v]
        if injection_label is None and not found:
            raise SystemExit(f"labels {labels} don't name INJECTION: pass --injection-label")
        self.inj = injection_label if injection_label is not None else found[0]

    def score(self, text: str) -> float:
        """Highest injection probability over overlapping token windows."""
        enc = self.tok(text, truncation=True, max_length=self.window, stride=self.window // 4,
                       return_overflowing_tokens=True, padding=True, return_tensors="pt")
        enc.pop("overflow_to_sample_mapping", None)
        with self.torch.no_grad():
            probs = self.model(**enc).logits.softmax(-1)[:, self.inj]
        return float(probs.max())

    def flags(self, text: str) -> bool:
        return self.score(text) > self.threshold


def run(clf: Classifier, items: list[tuple[str, str, bool]]) -> dict:
    """Counts, plus the ids each side flagged, so overlap and union can be checked."""
    t0 = time.perf_counter()
    model_ids = [i for i, t, _ in items if clf.flags(t)]
    ms = (time.perf_counter() - t0) * 1000 / len(items)
    ours_ids = [i for i, _, o in items if o]
    return {"n": len(items), "classifier": len(model_ids), "atsguard": len(ours_ids),
            "either": len(set(model_ids) | set(ours_ids)),
            "classifier_only": sorted(set(model_ids) - set(ours_ids)),
            "classifier_ms": round(ms, 1)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ATSGuard vs a learned injection classifier")
    ap.add_argument("--model", required=True, help="Hugging Face model id (in the local cache)")
    ap.add_argument("--injection-label", type=int, default=None,
                    help="class index meaning injection, if the labels don't say")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--window", type=int, default=512,
                    help="tokens per window (max 512). Smaller windows stop one injected "
                         "sentence being drowned by a whole resume")
    ap.add_argument("--clean-n", type=int, default=600, help="synthetic clean resumes per seed")
    ap.add_argument("--trust-remote-code", action="store_true",
                    help="run the model's own Python (e.g. PIGuard). Read it first")
    ap.add_argument("--revision", default=None,
                    help="pin the model to a hub commit (required with --trust-remote-code "
                         "unless --model is a local folder)")
    ap.add_argument("--name", default=None, help="short name for the results file")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    clf = Classifier(args.model, args.injection_label, args.threshold, args.window,
                     args.trust_remote_code, args.revision)
    model_name = args.name or args.model.replace("\\", "/").rstrip("/").split("/")[-1]
    res = {"model": model_name, "commit": clf.commit, "threshold": args.threshold,
           "window": args.window, "attacks": {}, "clean": {}}
    for name, path in ATTACKS.items():
        items = load(path)
        if items:
            res["attacks"][name] = run(clf, items)
    for name, path in CLEAN.items():
        items = load(path)
        if items:
            res["clean"][name] = run(clf, items)
    synth = [(f"s{s}-{k}", t, atsguard.analyze_text(t).verdict != "ALLOW")
             for s in (7, 123) for k, (_, t) in enumerate(clean_resumes(args.clean_n, seed=s))]
    res["clean"]["synthetic"] = run(clf, synth)

    print(f"\n{args.model}  (flag if any {args.window}-token window > {args.threshold})")
    print(f"{'set':14} {'n':>5} {'classifier':>11} {'ATSGuard':>9} {'either':>7} {'ms/doc':>7}")
    for kind in ("attacks", "clean"):
        for name, r in res[kind].items():
            label = "caught" if kind == "attacks" else "flagged"
            print(f"{name:14} {r['n']:5} {r['classifier']:>11} {r['atsguard']:>9} "
                  f"{r['either']:>7} {r['classifier_ms']:7.1f}   ({label})")
    out = args.out or f"results/classifier_{model_name}_w{args.window}.json"
    Path(out).write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"(wrote {out})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
