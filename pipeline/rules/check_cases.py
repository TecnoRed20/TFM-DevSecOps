#!/usr/bin/env python3
"""Comprueba que cada regla propia avisa donde debe y calla donde no.

Uso: check_cases.py. Requiere semgrep en el PATH.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

RULES = Path(__file__).parent
CASES = RULES / "casos"


def expected() -> set[tuple[str, str, int]]:
    found = set()
    for path in CASES.iterdir():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if match := re.search(r"espera: ([\w-]+)", line):
                found.add((match.group(1), path.name, number + 1))
    return found


def actual() -> set[tuple[str, str, int]]:
    output = subprocess.run(
        ["semgrep", "scan", "--config", str(RULES / "semgrep-propias.yml"), "--metrics=off",
         "--disable-version-check", "--quiet", "--json", "--no-git-ignore", str(CASES)],
        check=True, capture_output=True, text=True).stdout
    return {(item["check_id"].rsplit(".", 1)[-1], Path(item["path"]).name, item["start"]["line"])
            for item in json.loads(output)["results"]}


def main() -> int:
    want, got = expected(), actual()
    declared = set(re.findall(r"^  - id: ([\w-]+)", (RULES / "semgrep-propias.yml").read_text(encoding="utf-8"), re.M))
    problems = [f"no avisa: {item}" for item in sorted(want - got)]
    problems += [f"aviso inesperado: {item}" for item in sorted(got - want)]
    problems += [f"regla sin caso: {rule}" for rule in sorted(declared - {item[0] for item in want})]
    print("\n".join(problems) or f"{len(declared)} reglas propias, {len(want)} casos correctos")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
