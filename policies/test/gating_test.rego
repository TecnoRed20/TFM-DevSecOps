package tfm.gating

import future.keywords.in

test_empty_input_has_explicit_allow {
    decision.block == false with input as {
        "context": {"branch": "main", "commit": "test", "repo": "test"},
        "findings": []
    }
}

test_seed_branch_is_warn {
    decision.mode == "warn" with input as {
        "context": {"branch": "seed/v1", "commit": "test", "repo": "test"},
        "findings": []
    }
}

test_yaml_branch_mode_is_used {
    decision.mode == "warn" with data.modes as {"main": "warn"} with input as {
        "context": {"branch": "main", "commit": "test", "repo": "test"},
        "findings": []
    }
}

test_unknown_branch_fails_closed {
    decision.mode == "block" with input as {
        "context": {"branch": "v1.0.0", "commit": "test", "repo": "test"},
        "findings": []
    }
}

test_yaml_threshold_is_used {
    decision.block == true with data.rules as [{
        "id": "TEST-EPSS", "action": "block", "rationale": "synthetic",
        "when": {"severity": "high", "epss_gt": 0.1}
    }] with input as {
        "context": {"branch": "main", "commit": "test", "repo": "test"},
        "findings": [{
            "id": "TEST-ADVISORY", "source": "test", "category": "sca",
            "severity": "high", "cvss": 7.5, "epss": 0.2, "kev": false,
            "package": "test", "location": "test", "vex_status": null
        }]
    }
}

test_invalid_rule_does_not_produce_a_decision {
    not decision with data.rules as [{
        "id": "TEST-INVALID", "action": "block", "rationale": "synthetic",
        "when": {"unknown_condition": true}
    }] with input as {
        "context": {"branch": "main", "commit": "test", "repo": "test"},
        "findings": []
    }
}

# ---- Critical bloquea siempre ----
test_critical_blocks {
    decision.block == true with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [
            {
                "id": "CVE-2024-0001", "source": "trivy", "category": "sca",
                "severity": "critical", "cvss": 9.8, "epss": 0.0, "kev": false,
                "package": "pkg:nuget/Foo@1.0.0", "fixed_in": "1.1.0",
                "location": "api-dotnet", "vex_status": null
            }
        ]
    }
}

# ---- High + EPSS alto bloquea ----
test_high_epss_blocks {
    decision.block == true with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "CVE-2024-0002", "source": "trivy", "category": "sca",
            "severity": "high", "cvss": 7.5, "epss": 0.91, "kev": false,
            "package": "pkg:npm/bar@1.0.0", "fixed_in": "1.0.1",
            "location": "svc-node", "vex_status": null
        }]
    }
}

# ---- High + EPSS bajo NO bloquea ----
test_high_unknown_epss_blocks {
    decision.block == true with input as {
        "context": {"branch": "main", "commit": "test", "repo": "test"},
        "findings": [{
            "id": "TEST-ADVISORY", "category": "sca", "severity": "high", "cvss": 7.5,
            "epss": null, "kev": false, "package": "test", "location": "test", "vex_status": null
        }]
    }
}

test_high_low_epss_no_block {
    decision.block == false with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "CVE-2024-0003", "source": "trivy", "category": "sca",
            "severity": "high", "cvss": 7.5, "epss": 0.05, "kev": false,
            "package": "pkg:npm/bar@1.0.0", "fixed_in": "1.0.1",
            "location": "svc-node", "vex_status": null
        }]
    }
}

# ---- KEV bloquea aun siendo medium ----
test_kev_blocks {
    decision.block == true with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "CVE-2024-0004", "source": "trivy", "category": "sca",
            "severity": "medium", "cvss": 5.5, "epss": 0.01, "kev": true,
            "package": "pkg:gem/foo@1", "fixed_in": "1.1",
            "location": "x", "vex_status": null
        }]
    }
}

# ---- VEX not_affected ignora ----
test_vex_not_affected_ignores {
    decision.block == false with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "CVE-2024-0005", "source": "trivy", "category": "sca",
            "severity": "critical", "cvss": 9.8, "epss": 0.9, "kev": true,
            "package": "pkg:npm/baz@1.0.0", "fixed_in": null,
            "location": "x", "vex_status": "not_affected"
        }]
    }
}

# ---- Secret SIEMPRE bloquea ----
test_secret_blocks {
    decision.block == true with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "SECRET-001", "source": "gitleaks", "category": "secret",
            "severity": "high", "cvss": null, "epss": null, "kev": false,
            "package": null, "fixed_in": null,
            "location": ".env", "vex_status": null
        }]
    }
}

# ---- SAST low NO bloquea ----
test_sast_low_no_block {
    decision.block == false with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "SAST-1", "source": "semgrep", "category": "sast",
            "severity": "low", "cvss": null, "epss": null, "kev": false,
            "package": null, "fixed_in": null,
            "location": "Api.cs:10", "vex_status": null
        }]
    }
}

# ---- IaC high bloquea ----
test_iac_high_blocks {
    decision.block == true with input as {
        "context": {"branch": "main", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "CKV_DOCKER_3", "source": "checkov", "category": "iac",
            "severity": "high", "cvss": null, "epss": null, "kev": false,
            "package": null, "fixed_in": null,
            "location": "Dockerfile:5", "vex_status": null
        }]
    }
}

# ---- En rama feature/* el modo es warn (no bloquea) ----
test_feature_branch_warn_only {
    decision.block == false with input as {
        "context": {"branch": "feature/x", "commit": "abc", "repo": "x"},
        "findings": [{
            "id": "CVE-2024-0099", "source": "trivy", "category": "sca",
            "severity": "critical", "cvss": 9.8, "epss": 0.99, "kev": true,
            "package": "p", "fixed_in": "1.0",
            "location": "x", "vex_status": null
        }]
    }
}
