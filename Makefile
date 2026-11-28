# =========================================================================
# TFM DevSecOps — root Makefile
# Uso típico:
#   make doctor                Comprueba dependencias del entorno
#   make up                    Levanta la app (compose dev)
#   make down                  Apaga la app
#   make pipeline-local        Corre el pipeline completo en local (WSL)
#   make eval-baseline         5 runs sobre main para baseline
#   make eval-seeds            Aplica y mide cada seed/vN
#   make eval-analyze          Genera tablas y figuras
#   make verify IMG=<digest>   Verifica firma cosign + provenance SLSA
#   make clean                 Limpia artefactos volátiles
# =========================================================================

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

SERVICES   ?= api-dotnet svc-node web-react
export SERVICES
COMPOSE    := docker compose --env-file infraestructura/.env -f infraestructura/docker-compose.yml
COMPOSE_DEV := $(COMPOSE) -f infraestructura/docker-compose.dev.yml
COMPOSE_CI  := $(COMPOSE) -f infraestructura/docker-compose.ci.yml
REPORTS    := reports

.PHONY: help
help:
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

.PHONY: doctor
doctor: ## Verifica binarios mínimos en PATH
	bash scripts/doctor.sh

.PHONY: up
up: ## Compose dev up (build + watch)
	$(COMPOSE_DEV) up --build -d
	$(COMPOSE) ps

.PHONY: down
down: ## Detiene el laboratorio sin borrar datos
	$(COMPOSE) down

.PHONY: logs
logs: ## Tail logs
	$(COMPOSE) logs -f --tail=200

# -------------------------------------------------------------------------
# Pipeline local
# -------------------------------------------------------------------------
.PHONY: pipeline-local
pipeline-local: ## Pipeline local sin publicacion ni firma externa
	bash scripts/pipeline-local.sh

.PHONY: secret-scan
secret-scan:
	@mkdir -p $(REPORTS)
	bash scripts/run-secret-scan.sh

.PHONY: build-test
build-test:
	bash scripts/run-build-test.sh

.PHONY: sast
sast:
	bash scripts/run-sast.sh

.PHONY: sca
sca:
	bash scripts/run-sca.sh

.PHONY: iac-scan
iac-scan:
	bash scripts/run-iac.sh

.PHONY: container-build
container-build:
	bash scripts/run-container-build.sh

.PHONY: container-scan
container-scan:
	bash scripts/run-container-scan.sh

.PHONY: sbom
sbom:
	bash scripts/run-sbom.sh

.PHONY: sign-local
sign-local: ## Firma con clave local (key-based) — fallback para entorno sin OIDC
	bash scripts/run-sign-keyfile.sh

.PHONY: gating
gating:
	bash scripts/run-gating.sh

.PHONY: test-security
test-security:
	python3 -m unittest discover -s testing -p 'test_*.py' -v

# -------------------------------------------------------------------------
# Evaluación
# -------------------------------------------------------------------------
.PHONY: eval-baseline
eval-baseline:
	bash evaluacion/scripts/eval-baseline.sh

.PHONY: eval-seeds
eval-seeds:
	bash evaluacion/scripts/eval-seeds.sh

.PHONY: eval-analyze
eval-analyze:
	python3 evaluacion/scripts/analyze.py
	python3 evaluacion/scripts/figures.py

# -------------------------------------------------------------------------
# Policies
# -------------------------------------------------------------------------
.PHONY: policies-test
policies-test: ## Conftest verify de policies
	bash scripts/policies-test.sh

.PHONY: policies-fmt
policies-fmt:
	opa fmt -w policies/

# -------------------------------------------------------------------------
# Verificación de firma
# -------------------------------------------------------------------------
.PHONY: verify
verify:
	@[ -n "$(IMG)" ] || (echo "Usage: make verify IMG=registry/x@sha256:..."; exit 1)
	bash scripts/verify-deploy.sh $(IMG)

# -------------------------------------------------------------------------
# Lint del propio repo
# -------------------------------------------------------------------------
.PHONY: lint-pipeline
lint-pipeline:
	bash scripts/lint-pipeline.sh

# -------------------------------------------------------------------------
# Limpieza
# -------------------------------------------------------------------------
.PHONY: clean
clean:
	rm -rf $(REPORTS)/ codigo/**/bin codigo/**/obj codigo/**/dist codigo/**/node_modules
	@echo "cleaned"
