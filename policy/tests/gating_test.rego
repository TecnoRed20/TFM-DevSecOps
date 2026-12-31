# Batería de política. Cada caso fija el resultado esperado antes de ejecutar.
# VEX incompleto e informe ausente se prueban en Python, donde se validan.
package tfm.gating_test

import data.tfm.gating

base := {
	"id": "CVE-2026-0001", "aliases": [], "source": "trivy", "category": "sca",
	"severity": "low", "severity_source": "low", "cvss": 3.1, "cvss_source": "nvd",
	"epss": 0.01, "kev": false, "package": "pkg:npm/demo@1.0.0", "fixed_in": "1.0.1",
	"location": "app/demo", "vex_status": null, "rule_origin": null, "title": "demo",
}

decide(branch, changes) := result if {
	entry := object.union(base, changes)
	result := gating.decision with input as {"context": {"branch": branch, "commit": "abc"}, "findings": [entry]}
}

test_sin_hallazgos_apto if {
	result := gating.decision with input as {"context": {"branch": "main", "commit": "abc"}, "findings": []}
	not result.block
	result.decision == "apta"
}

test_cvss_6_9_apto if not decide("main", {"severity": "medium", "cvss": 6.9}).block

test_cvss_7_0_epss_bajo_apto if not decide("main", {"severity": "high", "cvss": 7.0}).block

test_cvss_8_9_epss_bajo_apto if not decide("main", {"severity": "high", "cvss": 8.9}).block

test_cvss_9_0_bloquea if decide("main", {"severity": "critical", "cvss": 9.0}).rules == ["VULN-CRITICAL"]

test_epss_0_50_apto if not decide("main", {"severity": "high", "epss": 0.5}).block

test_epss_0_51_bloquea if decide("main", {"severity": "high", "epss": 0.51}).rules == ["VULN-HIGH-EPSS"]

test_high_sin_epss_bloquea if decide("main", {"severity": "high", "epss": null}).rules == ["VULN-HIGH-UNKNOWN"]

test_epss_cero_no_es_desconocido if not decide("main", {"severity": "high", "epss": 0}).block

test_kev_low_bloquea if decide("main", {"kev": true}).rules == ["VULN-KEV"]

test_kev_con_vex_bloquea if {
	result := decide("main", {"kev": true, "severity": "critical", "vex_status": "not_affected"})
	result.rules == ["VULN-KEV"]
	result.kev_con_excepcion == ["CVE-2026-0001"]
}

test_critical_con_vex_apto if not decide("main", {"severity": "critical", "vex_status": "not_affected"}).block

test_critical_corregido_apto if not decide("main", {"severity": "critical", "vex_status": "fixed"}).block

test_critical_en_investigacion_bloquea if decide("main", {"severity": "critical", "vex_status": "under_investigation"}).block

test_secreto_bloquea if decide("main", {"category": "secret", "severity": "low", "epss": null}).rules == ["SECRET-FOUND"]

test_sast_medium_apto if not decide("main", {"category": "sast", "severity": "medium", "epss": null}).block

test_sast_high_bloquea if decide("main", {"category": "sast", "severity": "high", "epss": null}).rules == ["SAST-HIGH"]

test_iac_medium_apto if not decide("main", {"category": "iac", "severity": "medium", "epss": null}).block

test_iac_high_bloquea if decide("main", {"category": "iac", "severity": "high", "epss": null}).rules == ["IAC-HIGH"]

test_vex_no_anula_sast if decide("main", {"category": "sast", "severity": "high", "vex_status": "not_affected"}).block

test_feature_registra_y_no_bloquea if {
	result := decide("feature/x", {"severity": "critical"})
	not result.block
	result.mode == "warn"
	result.summary.violations == 1
}

test_release_bloquea if decide("release/1.0", {"severity": "critical"}).block

test_rama_desconocida_bloquea if decide("otra", {"severity": "critical"}).block

test_infraccion_trazable if {
	some violation in decide("main", {"severity": "critical"}).violations
	violation.finding == "CVE-2026-0001"
	violation.fixed_in == "1.0.1"
	violation.reason != ""
}

test_regla_mal_formada_sin_decision if {
	broken := [{"id": "X", "vex": true, "rationale": "x", "when": {"severidad": "high"}}]
	not gating.decision with input as {"context": {"branch": "main", "commit": "abc"}, "findings": []}
		with data.rules as broken
}

test_modo_no_valido_sin_decision if {
	not gating.decision with input as {"context": {"branch": "main", "commit": "abc"}, "findings": []}
		with data.modes as {"main": "ignorar"}
}

test_hallazgo_invalido_sin_decision if {
	not gating.decision with input as {
		"context": {"branch": "main", "commit": "abc"},
		"findings": [object.union(base, {"severity": "altísima"})],
	}
}
