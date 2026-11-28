#!/usr/bin/env python3
import os, sys, subprocess
HERE = os.path.dirname(os.path.abspath(__file__))
sys.exit(subprocess.call([
    sys.executable, os.path.join(HERE, "..", "analyze.py"),
    "--baseline", "evaluacion/results/baseline.json",
    "--seeds",    "evaluacion/results/seeds-summary.json",
    "--dataset",  "evaluacion/dataset/seeds.yaml",
    "--out",      "evaluacion/results/analysis.md",
    *sys.argv[1:],
], cwd=os.path.abspath(os.path.join(HERE, "../.."))))
