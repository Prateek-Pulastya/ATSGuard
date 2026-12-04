#!/usr/bin/env python3
"""
Export ResumeShield's synthetic benchmark corpus (Barach, arXiv:2609.20188,
Apache-2.0) into ATSGuard's [{id, text}] format, so it runs through
evaluate_external.py and benchmark_v2.py.

Their corpus is produced by a seeded generator, so this imports build_corpus from
a ResumeShield checkout and uses its defaults (104 documents, seed 1337). Nothing
of theirs is copied into this repo; the output folder is gitignored.

  git clone https://github.com/jbarach2012/ResumeShield
  python -I resumeshield_export.py path/to/ResumeShield external/resumeshield

Writes rs_standard.json (36), rs_evasive.json (36, their adaptive-attacker
family) and rs_clean.json (32). Extra fields (technique, base_id) are ignored by
the evaluators and kept for per-technique breakdowns and clean-twin checks.
"""
import json
import sys
from pathlib import Path


def main(checkout: str, out: str) -> None:
    sys.path.insert(0, str(Path(checkout).resolve()))
    from resumeshield.benchmark.corpus import build_corpus

    splits = {"rs_standard": [], "rs_evasive": [], "rs_clean": []}
    for s in build_corpus():
        key = f"rs_{s.family}" if s.injected else "rs_clean"
        splits[key].append({"id": s.doc_id, "text": s.raw,
                            "technique": s.technique, "base_id": s.base_id})
    Path(out).mkdir(parents=True, exist_ok=True)
    for name, rows in splits.items():
        Path(out, f"{name}.json").write_text(
            json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"{name}: {len(rows)}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
