#!/usr/bin/env python3
"""
Optional semantic layer (v2.1): learned prompt-injection classifiers plugged
into atsguard's existing `judge` hook.

The regex detector catches command-shaped injection; a classifier catches what
rules can't express (other languages, encoded or paraphrased instructions,
<meta> payloads). Measured side by side, PIGuard (512-token windows) and
ProtectAI DeBERTa v2 (64-token windows) took blind-corpus detection from 11/25
to 16/25 with no new false positives (results/README.md).

Needs `pip install torch transformers` and the models in the local Hugging Face
cache; it runs offline. atsguard.py stays stdlib-only and never imports this
module except for its --judge flag.

    import atsguard, semantic_judge
    judge = semantic_judge.from_specs(
        ["ProtectAI/deberta-v3-base-prompt-injection-v2@64", "path/to/PIGuard/snapshot@512"],
        trust_remote_code=True)
    atsguard.analyze_text(resume_text, judge=judge)

A spec is MODEL[@WINDOW]: a hub id or a local snapshot folder, and the tokens
per scoring window (default 512). A model's own Python code (PIGuard ships some)
only ever runs from a local folder, and only with trust_remote_code: read it
first.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("HF_HUB_OFFLINE", "1")  # use the local cache, never download


def model_name(model: str) -> str:
    """Short name: the repo name, also for a cache snapshot folder
    (.../models--org--Name/snapshots/<commit> -> Name)."""
    p = Path(model)
    if p.parent.name == "snapshots":
        return p.parent.parent.name.split("--")[-1]
    return model.replace("\\", "/").rstrip("/").split("/")[-1]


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
    """One Hugging Face sequence classifier, scored over overlapping token windows:
    it reads at most 512 tokens, and one injected sentence in a whole resume can
    be drowned out, so the document's score is its highest window."""

    def __init__(self, model: str, injection_label: int | None = None, threshold: float = 0.5,
                 window: int = 512, trust_remote_code: bool = False, revision: str | None = None):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        if trust_remote_code and revision is None and not Path(model).is_dir():
            raise SystemExit("trust_remote_code on a hub model needs a pinned revision: "
                             "unpinned, a changed upstream repo would run new code")
        self.torch, self.threshold, self.window = torch, threshold, window
        self.name = model_name(model)
        self.tok = AutoTokenizer.from_pretrained(model, revision=revision)
        self.model = AutoModelForSequenceClassification.from_pretrained(
            model, revision=revision, trust_remote_code=trust_remote_code).eval()
        self.commit = model_commit(model, revision)
        labels = {i: str(v).upper() for i, v in self.model.config.id2label.items()}
        found = [i for i, v in labels.items() if "INJECTION" in v]
        if injection_label is None and not found:
            raise SystemExit(f"{self.name}: labels {labels} don't name INJECTION; "
                             "pass injection_label")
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


def make_judge(classifiers: list) -> callable:
    """An atsguard judge: injection when any classifier passes its threshold. The
    confidence is that classifier's probability, so atsguard blocks at >= 0.8 and
    flags below, as for any judge."""
    def judge(text: str) -> dict:
        p, clf = max(((c.score(text), c) for c in classifiers), key=lambda s: s[0] - s[1].threshold)
        return {"injection": p > clf.threshold, "confidence": p,
                "reason": f"{clf.name}: injection probability {p:.2f}"}
    return judge


def parse_spec(spec: str) -> tuple[str, int]:
    model, sep, window = spec.rpartition("@")
    return (model, int(window)) if sep and window.isdigit() else (spec, 512)


def from_specs(specs: list[str], trust_remote_code: bool = False):
    """Build a judge from MODEL[@WINDOW] specs. trust_remote_code applies only to
    local folders, so a model's own code is never fetched and run from the hub."""
    clfs = []
    for spec in specs:
        model, window = parse_spec(spec)
        clfs.append(Classifier(model, window=window,
                               trust_remote_code=trust_remote_code and Path(model).is_dir()))
    return make_judge(clfs)


def _selftest() -> int:
    """Judge logic with stand-in classifiers: no torch, runs in CI."""
    import atsguard

    class Fake:
        def __init__(self, name, p, threshold=0.5):
            self.name, self.p, self.threshold = name, p, threshold

        def score(self, text):
            return self.p

    r = make_judge([Fake("quiet", 0.2), Fake("loud", 0.9)])("x")
    assert r["injection"] and r["confidence"] == 0.9 and r["reason"].startswith("loud"), r
    assert not make_judge([Fake("quiet", 0.2)])("x")["injection"]
    clean = "Jane Doe, backend engineer, 8 years of Python and Postgres."
    for p, want in ((0.9, "BLOCK"), (0.6, "FLAG"), (0.1, "ALLOW")):
        got = atsguard.analyze_text(clean, judge=make_judge([Fake("m", p)])).verdict
        assert got == want, (p, got)
    assert parse_spec("org/model@64") == ("org/model", 64)
    assert parse_spec("org/model") == ("org/model", 512)
    assert parse_spec("C:/x@y/model") == ("C:/x@y/model", 512)
    assert model_name("/c/hub/models--leolee99--PIGuard/snapshots/dd78b24e") == "PIGuard"
    assert model_name("ProtectAI/deberta-v3-base-prompt-injection-v2") == \
        "deberta-v3-base-prompt-injection-v2"
    print("semantic_judge selftest OK")
    return 0


if __name__ == "__main__":
    sys.exit(_selftest() if "--selftest" in sys.argv else (print(__doc__) or 0))
