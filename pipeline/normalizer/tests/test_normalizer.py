"""Pruebas del normalizador, el enriquecimiento y el informe."""
import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "pipeline" / "normalizer"))

import enrich  # noqa: E402
import normalize  # noqa: E402

IAC = json.loads((ROOT / "policy" / "iac-severity.json").read_text(encoding="utf-8"))
CONTEXT = normalize.Context(["/work/repo"], IAC)


def trivy(*vulnerabilities, **extra):
    return {"SchemaVersion": 2, "Results": [{"Target": "/work/repo/app/x/package-lock.json",
                                             "Vulnerabilities": list(vulnerabilities), **extra}]}


def sarif(rule, uri="/work/repo/app/a.cs", **extra):
    return {"runs": [{"tool": {"driver": {"name": "t"}}, "results": [{
        "ruleId": rule, "level": "error", "message": {"text": "m"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 7}}}], **extra}]}]}


class Cvss(unittest.TestCase):
    def test_orden_de_fuentes(self):
        ratings = {"redhat": {"V3Score": 9.9}, "ghsa": {"V3Score": 8.0}, "nvd": {"V3Score": 5.0}}
        self.assertEqual(normalize.select_cvss(ratings), (5.0, "nvd"))
        ratings.pop("nvd")
        self.assertEqual(normalize.select_cvss(ratings), (8.0, "ghsa"))
        ratings.pop("ghsa")
        self.assertEqual(normalize.select_cvss(ratings), (9.9, "redhat"))

    def test_otras_fuentes_por_orden_alfabetico(self):
        self.assertEqual(normalize.select_cvss({"zeta": {"V3Score": 9.0}, "bitnami": {"V3Score": 4.0}}), (4.0, "bitnami"))

    def test_sin_v3_no_inventa_puntuacion(self):
        self.assertEqual(normalize.select_cvss({"nvd": {"V2Score": 9.0, "V40Score": 9.0}}), (None, None))

    def test_limites(self):
        self.assertEqual([normalize.severity_from_cvss(value) for value in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)],
                         ["info", "low", "low", "medium", "medium", "high", "high", "critical"])


class Lectores(unittest.TestCase):
    def test_ghsa_con_cve_se_identifica_por_el_cve(self):
        item = {"VulnerabilityID": "GHSA-aaaa-bbbb-cccc", "PkgName": "x", "InstalledVersion": "1",
                "References": ["https://nvd.nist.gov/vuln/detail/CVE-2026-1234"], "Severity": "HIGH"}
        found, = normalize.parse_trivy(trivy(item), "t", CONTEXT)
        self.assertEqual((found["id"], found["aliases"]), ("CVE-2026-1234", ["GHSA-aaaa-bbbb-cccc"]))
        self.assertEqual((found["severity"], found["cvss"]), ("high", None))
        self.assertEqual(found["location"], "app/x/package-lock.json")

    def test_secreto_nunca_conserva_el_valor(self):
        report = trivy(Secrets=[{"RuleID": "r", "Title": "t", "Match": "VALOR", "StartLine": 1}])
        self.assertNotIn("VALOR", json.dumps(list(normalize.parse_trivy(report, "t", CONTEXT))))

    def test_origen_de_la_regla_y_categoria(self):
        own, = normalize.parse_sarif(sarif("pipeline.rules.tfm-efcore-sqli-fromsqlraw"), "s", "semgrep", CONTEXT, lambda _: True)
        self.assertEqual((own["id"], own["rule_origin"], own["category"], own["severity"], own["location"]),
                         ("tfm-efcore-sqli-fromsqlraw", "propia", "sast", "high", "app/a.cs:7"))
        compose, = normalize.parse_sarif(sarif("yaml.docker-compose.security.no-new-privileges.no-new-privileges"),
                                         "s", "semgrep", CONTEXT, lambda _: True)
        self.assertEqual((compose["category"], compose["severity"], compose["rule_origin"]), ("iac", "medium", "general"))

    def test_descarta_avisos_que_no_son_de_seguridad_y_suprimidos(self):
        accepts = lambda rule: bool(normalize.DOTNET_SECURITY_RULE.match(rule))
        self.assertEqual(list(normalize.parse_sarif(sarif("CS8618"), "s", "d", CONTEXT, accepts)), [])
        self.assertEqual(len(list(normalize.parse_sarif(sarif("EF1002"), "s", "d", CONTEXT, accepts))), 1)
        self.assertEqual(list(normalize.parse_sarif(sarif("EF1002", suppressions=[{"kind": "inSource"}]), "s", "d", CONTEXT, accepts)), [])

    def test_severidad_de_checkov_sale_de_la_tabla(self):
        checks = [{"check_id": rule, "check_name": "n", "file_path": "/app/Dockerfile", "file_line_range": [1, 2]}
                  for rule in ("CKV_DOCKER_3", "CKV_DOCKER_2", "CKV_DOCKER_99")]
        found = list(normalize.parse_checkov({"results": {"failed_checks": checks}}, "c", CONTEXT))
        self.assertEqual([item["severity"] for item in found], ["high", "low", "medium"])

    def test_clave_de_h2_ignora_ubicacion_y_calificadores(self):
        first = normalize.finding(id="CVE-1", category="sca", source="trivy", package="pkg:deb/x@1?arch=amd64", location="a")
        second = {**first, "package": "pkg:deb/x@1", "location": "b"}
        self.assertEqual(normalize.h2_key(first), normalize.h2_key(second))
        self.assertNotEqual(normalize.technical_key(first), normalize.technical_key(second))


class FalloCerrado(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        empty_sarif = {"runs": [{"tool": {"driver": {}}, "results": []}]}
        reports = {"gitleaks.json": [], "semgrep.sarif": empty_sarif, "checkov.json": {"results": {"failed_checks": []}},
                   "trivy-fs-svc-node.json": trivy(), "eslint-svc-node.sarif": empty_sarif,
                   "trivy-image-svc-node.json": {**trivy(), "ArtifactType": "container_image", "Metadata": {"ImageID": "sha256:0"}}}
        for name, data in reports.items():
            (self.directory / name).write_text(json.dumps(data), encoding="utf-8")

    def run_normalize(self):
        return normalize.normalize(self.directory, ["svc-node"], CONTEXT)

    def test_paquete_completo_sin_hallazgos(self):
        result = self.run_normalize()
        self.assertEqual((result["findings"], len(result["informes"])), ([], 6))

    def test_cada_informe_obligatorio(self):
        for name in normalize.required_reports(["svc-node"]):
            path = self.directory / name
            original = path.read_bytes()
            for content in (None, b"", b"{", b"{}"):
                with self.subTest(informe=name, contenido=content):
                    path.unlink() if content is None else path.write_bytes(content)
                    with self.assertRaises(normalize.ReportError):
                        self.run_normalize()
                    path.write_bytes(original)

    def test_ejecucion_fallida_declarada_en_sarif(self):
        report = {"runs": [{"tool": {"driver": {}}, "results": [], "invocations": [{"executionSuccessful": False}]}]}
        (self.directory / "semgrep.sarif").write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaises(normalize.ReportError):
            self.run_normalize()


class Enriquecimiento(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.directory / "epss.csv").write_text(
            "#model_version:v1,score_date:2026-12-31\ncve,epss,percentile\nCVE-2026-0001,0,0\n", encoding="utf-8")
        (self.directory / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0002"}]}), encoding="utf-8")
        self.vex = self.directory / "vex.json"

    def exception(self, **changes):
        entry = {"id": "CVE-2026-0001", "affects": [{"ref": "pkg:npm/x@1"}],
                 "analysis": {"state": "not_affected", "justification": "code_not_present", "detail": "d"},
                 "properties": [{"name": "tfm:responsable", "value": "r"}, {"name": "tfm:emitida", "value": "2026-12-01"},
                                {"name": "tfm:caduca", "value": "2027-05-01"}], **changes}
        self.vex.write_text(json.dumps({"bomFormat": "CycloneDX", "vulnerabilities": [entry]}), encoding="utf-8")

    def run_enrich(self, today=date(2026, 12, 31), package="pkg:npm/x@1?a=b"):
        data = {"findings": [normalize.finding(id=identifier, category="sca", source="trivy", package=package)
                             for identifier in ("CVE-2026-0001", "CVE-2026-0002", "GHSA-x")]}
        return enrich.enrich(data, self.directory, self.vex, today)

    def test_distingue_cero_de_desconocido(self):
        self.exception()
        known, unknown, other = self.run_enrich()["findings"]
        self.assertEqual((known["epss"], unknown["epss"], other["epss"]), (0, None, None))
        self.assertEqual((known["kev"], unknown["kev"]), (False, True))

    def test_vex_vigente_caducado_y_de_otro_componente(self):
        self.exception()
        self.assertEqual(self.run_enrich()["findings"][0]["vex_status"], "not_affected")
        self.assertIsNone(self.run_enrich(package="pkg:npm/x@2")["findings"][0]["vex_status"])
        late = self.run_enrich(today=date(2027, 5, 2))
        self.assertIsNone(late["findings"][0]["vex_status"])
        self.assertEqual(len(late["enriquecimiento"]["vex"]["caducadas"]), 1)

    def test_vex_incompleto_o_demasiado_largo_es_error(self):
        cases = [{"analysis": {"state": "not_affected", "detail": "d"}}, {"affects": []}, {"properties": []},
                 {"properties": [{"name": "tfm:responsable", "value": "r"}, {"name": "tfm:emitida", "value": "2026-01-01"},
                                 {"name": "tfm:caduca", "value": "2027-01-01"}]}]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(enrich.FeedError):
                self.exception(**case)
                self.run_enrich()

    def test_sin_instantaneas_es_error(self):
        self.exception()
        for name in ("epss.csv", "kev.json"):
            path = self.directory / name
            content = path.read_bytes()
            path.unlink()
            with self.subTest(name=name), self.assertRaises(enrich.FeedError):
                self.run_enrich()
            path.write_bytes(content)


if __name__ == "__main__":
    unittest.main()
