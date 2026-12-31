#!/usr/bin/env bash
# Nivel 1 de portabilidad y reproducibilidad: decide sobre los paquetes de informes
# guardados en evaluation/data/paquetes y compara con la decisión registrada.
# Uso: equivalencia.sh carpeta-de-salida
source "$(dirname "$0")/../pipeline/scripts/lib.sh"
need python3 tar

output="${1:?Indique la carpeta de salida}"
mkdir -p "$output"
status=0
for package in "$ROOT"/evaluation/data/paquetes/*.tar.gz; do
  name="$(basename "$package" .tar.gz)"
  work="$(mktemp -d)"
  tar -xzf "$package" -C "$work"
  source "$work/contexto.env"
  code=0
  REPORTS_DIR="$work/reports" SNAPSHOT_DIR="$work/instantaneas" DECISION_DATE="$DECISION_DATE" \
    REPORT_ROOT="$REPORT_ROOT" POLICY_BRANCH=main POLICY_COMMIT="$PACKAGE_COMMIT" \
    bash "$ROOT/pipeline/scripts/decide.sh" > "$output/$name.log" 2>&1 || code=$?
  [[ "$code" -le 1 ]] || { cat "$output/$name.log"; fail "Error de ejecución con el paquete $name"; }
  cp "$work/reports/decision.json" "$output/$name.decision.json"
  cp "$work/reports/decision.md" "$output/$name.decision.md"
  python3 - "$output/$name.decision.json" "$ROOT/evaluation/data/paquetes/$name.esperado.json" "$name" "$PLATFORM" "$output" <<'PY' || status=1
import hashlib, json, sys
from pathlib import Path
actual, expected, name, platform, output = sys.argv[1:]
data = json.loads(Path(actual).read_text(encoding="utf-8"))
summary = {
    "decision": data["decision"], "reglas": data["rules"], "infracciones": len(data["violations"]),
    "politica_sha256": data["trazabilidad"]["politica_sha256"],
    "infracciones_sha256": hashlib.sha256(json.dumps(data["violations"], sort_keys=True).encode()).hexdigest(),
}
Path(output, f"{name}.resumen.json").write_text(json.dumps({"plataforma": platform, **summary}, indent=2) + "\n", encoding="utf-8")
if not Path(expected).is_file():
    print(f"{name}: {summary['decision']} · sin referencia registrada"); sys.exit(0)
same = json.loads(Path(expected).read_text(encoding="utf-8")) == summary
print(f"{name}: {summary['decision']} · {', '.join(summary['reglas']) or 'sin reglas'} · {'coincide' if same else 'DIFIERE'} ({platform})")
sys.exit(0 if same else 1)
PY
done
[[ "$status" -eq 0 ]] || fail "Alguna decisión no coincide con la registrada"
