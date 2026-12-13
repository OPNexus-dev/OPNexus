"""Mutation check helper (run manually, not collected by pytest).

    python tests/mutation_check.py tests/mutations_gui.json

Each mutation: {"file": ..., "old": ..., "new": ..., "tests": "pytest selection"}.
The file is patched, the selected tests must FAIL, then the file is restored.

What counts (S-13, 1.44 Phase 2): a mutation is KILLED only when pytest reports failing tests (exit code 1; 2 = interrupted, which is what a
mutation that breaks the import of a module looks like; 4 with "ImportError while loading conftest" is the same when the conftest imports it). It SURVIVES when every selected test passes (0). Everything else is an ERROR of the
selection itself and counts against the file like a survivor: 5 = nothing was collected (a `-k` that matches no test, a wrong path in the
selection: the mutation was never tested), 4 = pytest was called wrongly, 3 = internal error. An unreadable anchor is an ERROR too.
"""
import json
import shlex
import subprocess
import sys
from pathlib import Path

KILLED, SURVIVED, ERROR = "KILLED", "SURVIVED", "ERROR"
EXIT_CODE_MEANING = {3: "pytest internal error", 4: "pytest usage error (bad selection)", 5: "no tests collected (the selection matches nothing)"}


def classify(returncode: int) -> str:
    """The verdict for a pytest exit code (see the module docstring)."""
    if returncode in (1, 2):
        return KILLED
    if returncode == 0:
        return SURVIVED
    return ERROR


def run_mutation(m: dict) -> tuple[str, str]:
    """(verdict, detail) of one mutation; the file is patched for the run and always restored."""
    path = Path(m["file"])
    original = path.read_text()
    if original.count(m["old"]) != 1:
        return ERROR, f"anchor not unique/found: {m['file']}: {m['old'][:60]!r}"
    try:
        path.write_text(original.replace(m["old"], m["new"]))
        result = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *shlex.split(m["tests"])],
                                capture_output=True, text=True)
    finally:
        path.write_text(original)
    verdict = classify(result.returncode)
    # A mutation that breaks the import of a module the conftest imports ends in exit 4, not 2: still a kill (the tests could not even start).
    if result.returncode == 4 and "ImportError while loading conftest" in result.stdout + result.stderr:
        verdict = KILLED
    return verdict, EXIT_CODE_MEANING.get(result.returncode, f"pytest exit code {result.returncode}") if verdict == ERROR else ""


def main(spec_path: str) -> int:
    mutations = json.loads(Path(spec_path).read_text())
    bad = []
    for i, m in enumerate(mutations, 1):
        verdict, detail = run_mutation(m)
        label = m.get("name", m["old"][:50])
        print(f"[{i}] {verdict:8} {label}" + (f"  ({detail})" if detail else ""))
        if verdict != KILLED:
            bad.append(m)
    print(f"{len(mutations) - len(bad)}/{len(mutations)} mutations killed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
