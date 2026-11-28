# =========================================================================
# Policy as Code — TFM DevSecOps gating
# =========================================================================
# Entrada (input.findings): array normalizado de hallazgos.
# Esquema de findings (ver scripts/normalize.py):
#   {
#     id:        "CVE-2020-8203" | "RULE-XYZ" | hash,
#     source:    "trivy" | "dependency-check" | "semgrep" | "scs" |
#                "eslint" | "gitleaks" | "trufflehog" | "checkov" | "trivy-config",
#     category:  "sca" | "sast" | "secret" | "iac",
#     severity:  "critical" | "high" | "medium" | "low" | "info",
#     cvss:      number | null,
#     epss:      number | null,         # 0.0–1.0
#     kev:       boolean,
#     package:   string | null,
#     fixed_in:  string | null,
#     location:  string,
#     vex_status: "not_affected" | "fixed" | "under_investigation" | null
#   }
# Entrada (input.context): { branch: string, commit: string, repo: string }
# =========================================================================
package tfm.gating

import future.keywords.in
import future.keywords.if
import future.keywords.every

# ---------- Helpers ----------

default mode := "block"
default block := false

mode := m if {
    m := branch_mode(input.context.branch)
}

branch_mode(branch) := configured if {
    configured := data.modes[branch]
} else := configured if {
    matches := {value | some pattern, value in data.modes; glob.match(pattern, null, branch)}
    count(matches) == 1
    configured := matches[_]
} else := "block"

severity_rank := {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

severity_at_least(actual, threshold) if {
    severity_rank[actual] >= severity_rank[threshold]
}

# VEX: si el finding está marcado como not_affected o fixed, se ignora.
ignored(f) if {
    f.vex_status == "not_affected"
}
ignored(f) if {
    f.vex_status == "fixed"
}

# ---------- Rules ----------

finding_severity(finding) := level if {
    is_number(finding.cvss)
    ranks := [severity_rank[label] | some label, threshold in data.severity; finding.cvss >= threshold]
    rank := max(array.concat([0], ranks))
    some level
    severity_rank[level] == rank
} else := finding.severity

condition_matches("severity", expected, finding) if {
    finding_severity(finding) == expected
}

condition_matches("severity_gte", expected, finding) if {
    severity_at_least(finding_severity(finding), expected)
}

condition_matches("cvss_gte", expected, finding) if {
    is_number(finding.cvss)
    finding.cvss >= expected
}

condition_matches("epss_gt", expected, finding) if {
    is_number(finding.epss)
    finding.epss > expected
}

condition_matches("epss_missing", true, finding) if { finding.epss == null }
condition_matches("epss_missing", false, finding) if { is_number(finding.epss) }

condition_matches("kev", expected, finding) if {
    finding.kev == expected
}

condition_matches("category", expected, finding) if {
    finding.category == expected
}

config_valid if {
    is_object(data.modes)
    count(data.modes) > 0
    every pattern, value in data.modes {
        is_string(pattern)
        value in {"block", "warn"}
    }
    is_array(data.rules)
    count(data.rules) > 0
    every rule in data.rules {
        is_string(rule.id)
        is_string(rule.rationale)
        rule.action == "block"
        is_object(rule.when)
        count(rule.when) > 0
        every key, value in rule.when {
            valid_condition(key, value)
        }
    }
}

valid_condition(key, value) if {
    key in {"severity", "severity_gte"}
    value in object.keys(severity_rank)
}

valid_condition("category", value) if {
    value in {"sca", "sast", "secret", "iac"}
}

valid_condition("kev", value) if { is_boolean(value) }
valid_condition("epss_missing", value) if { is_boolean(value) }
valid_condition("epss_gt", value) if { is_number(value); value >= 0; value <= 1 }
valid_condition("cvss_gte", value) if { is_number(value); value >= 0; value <= 10 }

violation[violation_result] {
    some finding in input.findings
    not ignored(finding)
    some rule in data.rules
    every key, expected in rule.when {
        condition_matches(key, expected, finding)
    }
    violation_result := mk(rule.id, finding, rule.rationale)
}

# Constructor de violation
mk(rule_id, f, why) := {
    "rule":     rule_id,
    "finding":  f.id,
    "category": f.category,
    "severity": f.severity,
    "location": f.location,
    "package":  f["package"],
    "epss":     f.epss,
    "kev":      f.kev,
    "reason":   why
}

# ---------- Final decision ----------

violations := [v | v := violation[_]]

block if {
    mode == "block"
    count(violations) > 0
}

# Para uso desde conftest:
deny[msg] {
    block
    some i
    v := violations[i]
    msg := sprintf("[%s] %s :: %s (severity=%s) — %s",
        [v.rule, v.finding, v.location, v.severity, v.reason])
}

# Para CI scripts (run-gating.sh): salida JSON consolidada
decision := {
    "mode":       mode,
    "branch":     input.context.branch,
    "commit":     input.context.commit,
    "block":      block,
    "violations": violations,
    "summary":    summary
} if {
    config_valid
    is_array(input.findings)
    is_string(input.context.branch)
    is_string(input.context.commit)
}

summary := {
    "total":        count(input.findings),
    "ignored_vex":  count([f | f := input.findings[_]; ignored(f)]),
    "violations":   count(violations),
    "by_category":  by_cat,
    "by_severity":  by_sev
}

by_cat := {c: n |
    cats := {f.category | f := input.findings[_]}
    some c in cats
    n := count([f | f := input.findings[_]; f.category == c])
}

by_sev := {s: n |
    sevs := {f.severity | f := input.findings[_]}
    some s in sevs
    n := count([f | f := input.findings[_]; f.severity == s])
}
