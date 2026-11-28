import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import normalize
import enrich


class NormalizeTests(unittest.TestCase):
    def test_missing_report_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                normalize.expand([str(Path(directory) / "missing-*.json")])

    def test_invalid_json_is_an_error(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "invalid.json"
            report.write_text("{", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                normalize.read_json(str(report))

    def test_invalid_sarif_and_failed_scanner_are_errors(self):
        for data in ({}, {"runs": [{"invocations": [{"executionSuccessful": False}]}]}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                list(normalize.parse_sarif(data, "test.sarif", "semgrep", "sast"))

    def test_valid_empty_reports_are_allowed(self):
        self.assertEqual(list(normalize.parse_sarif({"runs": []}, "test", "semgrep", "sast")), [])
        self.assertEqual(list(normalize.parse_trivy({"SchemaVersion": 2}, "test")), [])
        self.assertEqual(list(normalize.parse_gitleaks([], "test")), [])

    def test_dependency_check_allows_empty_packages(self):
        report = {"dependencies": [{"packages": [], "vulnerabilities": [
            {"name": "TEST-ADVISORY", "severity": "HIGH"}
        ]}]}
        findings = list(normalize.parse_dependency_check(report, "test.json"))
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0]["package"])

    def test_ndjson_is_read_without_losing_rows_or_leaking_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "trufflehog.json"
            rows = [{"DetectorName": "Synthetic", "Raw": "test-only-value"},
                    {"DetectorName": "SyntheticSecond", "Verified": True}]
            report.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            findings = list(normalize.parse_trufflehog(normalize.read_trufflehog(str(report)), str(report)))
            self.assertEqual(len(findings), 2)
            self.assertNotIn("test-only-value", json.dumps(findings))

    def test_packages_with_same_advisory_remain_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "trivy.json"
            output = Path(directory) / "findings.json"
            vulnerabilities = [
                {"VulnerabilityID": "TEST-ADVISORY", "PkgName": package,
                 "InstalledVersion": "1.0", "Severity": "HIGH"}
                for package in ("first", "second")
            ]
            report.write_text(json.dumps({"Results": [
                {"Target": "package-lock.json", "Vulnerabilities": vulnerabilities}
            ]}), encoding="utf-8")
            with patch.object(sys, "argv", ["normalize", "--out", str(output), "--trivy", str(report)]):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(normalize.main(), 0)
            self.assertEqual(len(json.loads(output.read_text(encoding="utf-8"))["findings"]), 2)

    def test_repeated_report_arguments_preserve_all_services(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "findings.json"
            arguments = ["normalize", "--out", str(output)]
            for service in ("first", "second", "third"):
                report = Path(directory) / f"{service}.json"
                report.write_text(json.dumps({"Results": [{"Target": service, "Vulnerabilities": [
                    {"VulnerabilityID": "TEST", "PkgName": service, "InstalledVersion": "1", "Severity": "HIGH"}
                ]}]}), encoding="utf-8")
                arguments.extend(["--trivy", str(report)])
            with patch.object(sys, "argv", arguments), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(normalize.main(), 0)
            self.assertEqual(len(json.loads(output.read_text(encoding="utf-8"))["findings"]), 3)

    def test_trivy_preserves_secrets_and_misconfigurations(self):
        report = {"Results": [{"Target": "test", "Secrets": [{"RuleID": "TEST-SECRET", "Match": "hidden"}],
                               "Misconfigurations": [{"ID": "TEST-IAC", "Severity": "HIGH"}]}]}
        findings = list(normalize.parse_trivy(report, "test.json"))
        self.assertEqual({item["category"] for item in findings}, {"secret", "iac"})
        self.assertNotIn("hidden", json.dumps(findings))

    def test_vex_is_scoped_and_expiring(self):
        with tempfile.TemporaryDirectory() as directory:
            vex = Path(directory) / "vex.json"
            document = {"bomFormat": "CycloneDX", "vulnerabilities": [{
                "id": "TEST", "affects": [{"ref": "pkg:npm/test@1.0"}],
                "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "Synthetic test evidence"},
                "properties": [{"name": "tfm:expires", "value": "9999-12-31"}]
            }]}
            vex.write_text(json.dumps(document), encoding="utf-8")
            findings = [normalize.finding(id="TEST", package=package) for package in ("pkg:npm/test@1.0", "pkg:npm/other@1.0")]
            normalize.apply_vex(findings, str(vex))
            self.assertEqual(findings[0]["vex_status"], "not_affected")
            self.assertIsNone(findings[1]["vex_status"])
            document["vulnerabilities"][0]["properties"][0]["value"] = "2000-01-01"
            vex.write_text(json.dumps(document), encoding="utf-8")
            findings = [normalize.finding(id="TEST", package="pkg:npm/test@1.0")]
            normalize.apply_vex(findings, str(vex))
            self.assertIsNone(findings[0]["vex_status"])

    def test_unscoped_vex_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            vex = Path(directory) / "vex.json"
            vex.write_text(json.dumps({"bomFormat": "CycloneDX", "vulnerabilities": [
                {"id": "TEST", "analysis": {"state": "not_affected"}}
            ]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                normalize.apply_vex([], str(vex))


class EnrichmentTests(unittest.TestCase):
    def test_offline_requires_sources_for_cves(self):
        with self.assertRaises(ValueError):
            enrich.load_kev(None, True)
        with self.assertRaises(ValueError):
            enrich.load_epss(None, True, ["TEST"])

    def test_feed_network_errors_are_not_silenced(self):
        with patch("urllib.request.urlopen", side_effect=OSError("synthetic outage")):
            with self.assertRaises(OSError):
                enrich.load_kev(None, False)
            with self.assertRaises(OSError):
                enrich.load_epss(None, False, ["TEST"])

    def test_epss_header_and_probability_are_validated(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "epss.csv"
            for content in ("invalid\n", "cve,epss\nTEST,1.5\n", "cve,epss\nTEST,nan\n"):
                source.write_text(content, encoding="utf-8")
                with self.subTest(content=content), self.assertRaises(ValueError):
                    enrich.load_epss(str(source), True, ["TEST"])
            source.write_text("# synthetic fixture\ncve,epss\nTEST,0.5\n", encoding="utf-8")
            self.assertEqual(enrich.load_epss(str(source), True, ["TEST"]), {"TEST": 0.5})


if __name__ == "__main__":
    unittest.main()