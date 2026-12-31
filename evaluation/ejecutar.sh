#!/usr/bin/env bash
# Ejecuta una configuración del estudio y guarda su ficha junto a los informes.
# Un bloqueo por política es una ejecución válida; un error de ejecución, no.
# Uso: ejecutar.sh audit|base-t hipótesis variante repetición
source "$(dirname "$0")/../pipeline/scripts/lib.sh"
configuration="$1" hypothesis="$2" variant="$3" repetition="$4"
started="$(date -u +%FT%TZ)"
code=0
bash "$ROOT/pipeline/scripts/run.sh" "$configuration" || code=$?

python3 - "$REPORTS_DIR" "$configuration" "$hypothesis" "$variant" "$repetition" "$started" "$code" \
  "$PLATFORM" "$RUN_URL" "${GITHUB_SHA:-$COMMIT}" <<'PY'
import csv, json, os, sys
from pathlib import Path
reports, configuration, hypothesis, variant, repetition, started, code, platform, url, commit = sys.argv[1:]
reports = Path(reports)
stages = list(csv.DictReader((reports / "etapas.csv").open(encoding="utf-8")))
decision = None
if (reports / "decision.json").is_file():
    data = json.loads((reports / "decision.json").read_text(encoding="utf-8"))
    decision = {"decision": data["decision"], "reglas": data["rules"], "infracciones": len(data["violations"])}
sheet = {
    "configuracion": configuration, "hipotesis": hypothesis, "variante": variant, "repeticion": int(repetition),
    "inicio_utc": started, "plataforma": platform, "ejecucion": url, "commit": commit,
    "ejecutor": {key: os.environ.get(key) for key in ("RUNNER_NAME", "ImageOS", "ImageVersion")},
    "cpus": os.cpu_count(), "codigo": int(code), "valida": int(code) in (0, 1),
    "segundos": round(sum(float(stage["segundos"]) for stage in stages), 3), "decision": decision,
}
(reports / "ficha.json").write_text(json.dumps(sheet, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps(sheet, indent=2, ensure_ascii=False))
PY
[[ "$code" -le 1 ]] || fail "Ejecución no válida"
