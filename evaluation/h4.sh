#!/usr/bin/env bash
# H4: tres comprobaciones positivas y tres negativas por cada imagen publicada.
# Pensado para un entorno limpio: no usa el código ni credenciales.
# Uso: h4.sh publicacion.json carpeta-de-salida
source "$(dirname "$0")/../pipeline/scripts/lib.sh"
need jq cosign

publication="${1:?}" output="${2:?}"
export EXPECTED_REPO="${EXPECTED_REPO:-TecnoRed20/TFM-DevSecOps}"
verify="$ROOT/pipeline/scripts/verify.sh"
mkdir -p "$output"
results="$output/h4.csv"
echo "imagen,prueba,esperado,obtenido,motivo" > "$results"

check() { # servicio prueba esperado orden...
  local service="$1" name="$2" expected="$3" code=0 obtained reason
  shift 3
  "$@" > "$output/$service-$name.log" 2>&1 || code=$?
  [[ "$code" -eq 0 ]] && obtained=correcta || obtained=rechazada
  reason="$(grep '^\[ERROR\]' "$output/$service-$name.log" | tail -n 1 | sed 's/^\[ERROR\] //; s/"/'"'"'/g')" || true
  echo "$service,$name,$expected,$obtained,\"$reason\"" >> "$results"
  log "$service · $name: $obtained (se esperaba $expected)"
}

mapfile -t images < <(jq -r '.imagenes[] | "\(.servicio) \(.imagen)@\(.digest)"' "$publication")
[[ "${#images[@]}" -gt 0 ]] || fail "No hay imágenes publicadas: H4 no es aplicable"
for index in "${!images[@]}"; do
  read -r service image <<< "${images[$index]}"
  read -r _ other <<< "${images[$(((index + 1) % ${#images[@]}))]}"
  check "$service" verificacion correcta env KEEP_EVIDENCE="$output/$service" bash "$verify" "$image"
  # Identidad de otro repositorio.
  check "$service" otra-identidad rechazada env EXPECTED_REPO=otro/repositorio bash "$verify" "$image"
  # Un digest que existe en el registro, pero pertenece a otra imagen.
  check "$service" digest-ajeno rechazada bash "$verify" "${image%@*}@${other#*@}"
done
# Imagen real y pública que este flujo no ha firmado.
check externa sin-firma rechazada bash "$verify" \
  "docker.io/library/alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

cat "$results"
if awk -F, 'NR > 1 && $3 != $4 { bad = 1 } END { exit bad }' "$results"; then
  log "H4: ${#images[@]} de ${#images[@]} imágenes con firma, SBOM y procedencia; negativas rechazadas"
else
  fail "Algún resultado no coincide con el esperado"
fi
