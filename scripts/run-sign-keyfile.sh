#!/usr/bin/env bash
# Atajo: fuerza modo keyfile (claves locales) y delega en run-sign.sh
export MODE=keyfile
exec bash "$(dirname "$0")/run-sign.sh" "$@"
