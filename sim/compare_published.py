"""Compare the regenerated data/ and results/ files with the versions committed in git.

Prints 'Identical ...' and exits 0 when every value that matters is the same;
otherwise prints the differing files and exits 1.

One field is ignored: `n_files` in data/events_*.jsonl (number of files touched by a
commit). Git decides whether a delete+add pair is a rename (50% similarity cut-off), and
different git versions can decide differently for borderline pairs (for example one 2009
express commit). The field is descriptive only: no model, replay, table or figure uses it.
"""
import json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IGNORED_FIELDS = {"n_files"}


def published(path):
    r = subprocess.run(["git", "show", f"HEAD:{path}"], cwd=ROOT, capture_output=True)
    return r.stdout if r.returncode == 0 else None


def normalised(raw, path):
    if path.endswith(".jsonl"):
        rows = []
        for line in raw.decode().splitlines():
            d = json.loads(line)
            rows.append({k: v for k, v in d.items() if k not in IGNORED_FIELDS})
        return rows
    return raw


tracked = subprocess.run(["git", "ls-files", "data", "results"], cwd=ROOT, capture_output=True, text=True).stdout.split()
differ = []
for p in tracked:
    old = published(p)
    f = ROOT / p
    if old is None or not f.exists():
        differ.append(p); continue
    if normalised(old, p) != normalised(f.read_bytes(), p):
        differ.append(p)

if differ:
    print("Some files differ from the published ones:")
    for p in differ:
        print("  ", p)
    sys.exit(1)
print("Identical to the results published in the repository (ignoring the descriptive field n_files).")
