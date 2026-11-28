import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("tfm_experiment", ROOT / "evaluacion/experiment.py")
assert SPEC is not None and SPEC.loader is not None
experiment = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(experiment)
ANALYZE_SPEC = importlib.util.spec_from_file_location("tfm_analyze", ROOT / "evaluacion/analyze.py")
assert ANALYZE_SPEC is not None and ANALYZE_SPEC.loader is not None
analyze = importlib.util.module_from_spec(ANALYZE_SPEC)
ANALYZE_SPEC.loader.exec_module(analyze)


class ExperimentTests(unittest.TestCase):
    def test_gate_block_is_a_valid_measurement_but_missing_output_is_not(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = Path(directory)
            self.assertFalse(experiment.stage_completed("gating", 0, reports))
            (reports / "gating-report.json").write_text(json.dumps({"mode": "block", "block": True}), encoding="utf-8")
            self.assertTrue(experiment.stage_completed("gating", 1, reports))
            self.assertFalse(experiment.stage_completed("gating", 0, reports))
            self.assertFalse(experiment.stage_completed("sast", 2, reports))

    def test_failed_stage_stops_measurement(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            with patch.object(experiment.subprocess, "run", return_value=subprocess.CompletedProcess([], 2)) as run:
                result = experiment.measure_stages(ROOT, ("sast", "gating"), output, os.environ.copy())
            self.assertFalse(result["completed"])
            self.assertEqual(run.call_count, 1)
            self.assertEqual(result["findings"], [])

    def test_snapshot_is_isolated_and_excludes_credentials_and_builds(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source"
            code = source / "codigo"
            code.mkdir(parents=True)
            (code / "source.txt").write_text("original", encoding="utf-8")
            (code / ".env").write_text("SYNTHETIC=not-a-credential", encoding="utf-8")
            (code / "node_modules").mkdir()
            destination = Path(directory) / "copy"
            experiment.snapshot(source, destination)
            (destination / "codigo/source.txt").write_text("modified copy", encoding="utf-8")
            self.assertEqual((code / "source.txt").read_text(encoding="utf-8"), "original")
            self.assertFalse((destination / "codigo/.env").exists())
            self.assertFalse((destination / "codigo/node_modules").exists())

    def test_all_seed_patches_apply_only_in_a_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            for seed in ("v1", "v2", "v3", "v4", "v5"):
                destination = Path(directory) / seed
                experiment.snapshot(ROOT, destination)
                result = subprocess.run(["git", "apply", "--check", str(ROOT / "evaluacion/seeds" / f"{seed}.patch")],
                                        cwd=destination, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_runs_are_not_averaged(self):
        result = experiment.summarize_timings([
            {"completed": True, "stages": [{"stage": "sast", "elapsed_ms": 50}]},
            {"completed": False, "stages": [{"stage": "sast", "elapsed_ms": 900}]}
        ])
        self.assertEqual(result["valid_runs"], 1)
        self.assertEqual(result["by_stage_ms_avg"], {"sast": 50})

    def test_public_wrappers_do_not_mutate_git_history(self):
        for name in ("eval-baseline.sh", "eval-seeds.sh"):
            content = (ROOT / "evaluacion" / name).read_text(encoding="utf-8")
            self.assertIn('experiment.py"', content)
            for forbidden in ("git checkout", "git commit", "git reset", "|| true"):
                self.assertNotIn(forbidden, content)


class AnalysisTests(unittest.TestCase):
    def test_missing_labels_do_not_imply_zero_false_positives(self):
        self.assertIsNone(analyze.confusion_metrics([]))

    def test_metrics_use_reviewed_cases(self):
        cases = [{"id": str(index), "label": label, "evidence": "synthetic test", "justification": "unit test"}
                 for index, label in enumerate(("TP", "TP", "FP", "FN", "TN"))]
        metrics = analyze.confusion_metrics(cases)
        self.assertEqual(metrics["FP"], 1)
        self.assertAlmostEqual(metrics["precision"], 2 / 3)
        self.assertAlmostEqual(metrics["recall"], 2 / 3)
        self.assertAlmostEqual(metrics["f1"], 2 / 3)

    def test_unreviewed_cases_are_rejected(self):
        with self.assertRaises(ValueError):
            analyze.confusion_metrics([{"id": "test", "label": "TP"}])

    def test_detection_does_not_depend_on_branch_blocking(self):
        dataset = [{"id": "V1", "category": "sca", "match": {"ids": ["TEST"]}}]
        stats = analyze.seed_statistics([{"seed": "v1", "completed": True,
                                         "findings": [{"id": "TEST", "category": "sca"}],
                                         "decision": {"block": False}}], dataset)
        self.assertEqual(stats["v1"]["detected_runs"], 1)
        self.assertEqual(stats["v1"]["blocked_runs"], 0)

    def test_overhead_uses_distinct_complete_build_only_runs(self):
        self.assertIsNone(analyze.overhead_metrics([]))
        values = analyze.overhead_metrics([
            {"variant": "build-only", "completed": True, "total_ms": 100},
            {"variant": "full", "completed": True, "total_ms": 125},
            {"variant": "full", "completed": False, "total_ms": 5000}
        ])
        self.assertEqual(values["overhead_pct"], 25)


if __name__ == "__main__":
    unittest.main()