#!/usr/bin/env bash
# Aplica una semilla en la copia de trabajo actual, que debe ser desechable.
# Uso: apply.sh V1|V2|V3|V4|V5|base
source "$(dirname "$0")/../../pipeline/scripts/lib.sh"
need git

[[ "${DISPOSABLE_CLONE:-}" == true ]] || fail "Exporte DISPOSABLE_CLONE=true: modifica el código y el histórico"
seed="${1:?Indique la semilla}"
cd "$ROOT"
[[ -z "$(git status --porcelain --untracked-files=no)" ]] || fail "La copia tiene cambios sin confirmar"

case "$seed" in
  base) ;;
  V1|V2|V4|V5) git apply --whitespace=nowarn "evaluation/seeds/${seed,,}.patch" ;;
  V3)
    # El secreto entra en un commit y sale en el siguiente: solo queda en el histórico.
    # El valor se compone aquí para que el repositorio publicado no lo contenga.
    file=app/compose/produccion.env
    value="$(printf 'tfm-v3-valor-sintetico' | sha256sum | cut -c1-48)"
    author=(-c user.name=semilla -c user.email=semilla@invalid -c commit.gpgsign=false)
    printf 'JWT_SECRET=%s\n' "$value" > "$file"
    git add --force "$file"
    git "${author[@]}" commit --quiet --message "semilla V3: añade un secreto sintético"
    git rm --quiet "$file"
    git "${author[@]}" commit --quiet --message "semilla V3: retira el secreto"
    [[ ! -e "$file" ]] || fail "V3 debe estar ausente del árbol"
    ;;
  *) fail "Semilla desconocida: $seed" ;;
esac
log "Semilla aplicada: $seed"
