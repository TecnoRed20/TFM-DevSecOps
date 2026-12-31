# Lógica de decisión. Las reglas y los modos son datos (gating.yaml): cambiar un
# umbral no exige tocar este fichero. Si la política o la entrada no son válidas,
# `decision` queda sin definir y el script lo trata como error de ejecución.
package tfm.gating

severity_rank := {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

condition_keys := {"category", "severity", "severity_gte", "epss_gt", "epss_missing", "kev"}

# --- Modo por rama: exacto, después patrón y, si no se reconoce, bloqueo ---

default mode := "block"

mode := data.modes[input.context.branch]

mode := matched if {
	not data.modes[input.context.branch]
	candidates := {value | some pattern, value in data.modes; glob.match(pattern, null, input.context.branch)}
	count(candidates) == 1
	some matched in candidates
}

# --- Condiciones ---

matches("category", expected, finding) if finding.category == expected

matches("severity", expected, finding) if finding.severity == expected

matches("severity_gte", expected, finding) if severity_rank[finding.severity] >= severity_rank[expected]

matches("epss_gt", expected, finding) if {
	is_number(finding.epss)
	finding.epss > expected
}

matches("epss_missing", true, finding) if finding.epss == null

matches("kev", expected, finding) if finding.kev == expected

excepted(finding) if finding.vex_status in {"not_affected", "fixed"}

suppressed(rule, finding) if {
	rule.vex
	excepted(finding)
}

# --- Infracciones ---

violations contains violation if {
	some finding in input.findings
	some rule in data.rules
	every key, expected in rule.when { matches(key, expected, finding) }
	not suppressed(rule, finding)
	violation := {
		"rule": rule.id,
		"reason": rule.rationale,
		"finding": finding.id,
		"category": finding.category,
		"severity": finding.severity,
		"source": finding.source,
		"package": finding["package"],
		"fixed_in": finding.fixed_in,
		"location": finding.location,
		"cvss": finding.cvss,
		"cvss_source": finding.cvss_source,
		"epss": finding.epss,
		"kev": finding.kev,
	}
}

# --- Validación de política y entrada ---

valid_condition(key, value) if {
	key in {"severity", "severity_gte"}
	value in object.keys(severity_rank)
}

valid_condition("category", value) if value in {"sca", "sast", "secret", "iac"}

valid_condition(key, value) if {
	key in {"kev", "epss_missing"}
	is_boolean(value)
}

valid_condition("epss_gt", value) if {
	is_number(value)
	value >= 0
	value <= 1
}

policy_valid if {
	count(data.modes) > 0
	every value in data.modes { value in {"block", "warn"} }
	count(data.rules) > 0
	count({rule.id | some rule in data.rules}) == count(data.rules)
	every rule in data.rules {
		is_string(rule.rationale)
		is_boolean(rule.vex)
		count(rule.when) > 0
		every key, value in rule.when {
			key in condition_keys
			valid_condition(key, value)
		}
	}
}

input_valid if {
	is_string(input.context.branch)
	is_string(input.context.commit)
	is_array(input.findings)
	every finding in input.findings {
		is_string(finding.id)
		is_boolean(finding.kev)
		finding.category in {"sca", "sast", "secret", "iac"}
		finding.severity in object.keys(severity_rank)
	}
}

# --- Decisión ---

default block := false

block if {
	mode == "block"
	count(violations) > 0
}

decision := {
	"decision": {true: "bloqueada", false: "apta"}[block],
	"block": block,
	"mode": mode,
	"policy": data.nombre,
	"context": input.context,
	"rules": sort({violation.rule | some violation in violations}),
	"violations": sort(violations),
	"kev_con_excepcion": sort({finding.id | some finding in input.findings; finding.kev; excepted(finding)}),
	"summary": {
		"findings": count(input.findings),
		"violations": count(violations),
		"by_category": {category: total |
			some category in {finding.category | some finding in input.findings}
			total := count([1 | some finding in input.findings; finding.category == category])
		},
		"by_severity": {level: total |
			some level in {finding.severity | some finding in input.findings}
			total := count([1 | some finding in input.findings; finding.severity == level])
		},
	},
} if {
	policy_valid
	input_valid
}
