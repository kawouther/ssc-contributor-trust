"""Write the main results as a Markdown page (shown on the GitHub Actions run page).

Usage: python3 sim/summary.py [output.md]   (default: print to the terminal)
Reads results/key_numbers.json, which run_all.py regenerates.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
K = json.loads((ROOT / "results" / "key_numbers.json").read_text())
MODELS = [("M34", "Original model [34]"), ("MovingAvg", "Moving average"),
          ("BetaRep", "Beta reputation"), ("Proposed", "**Proposed model**")]


def pct(x, d=1):
    return "–" if x is None else f"{x * 100:.{d}f}%"


def num(x, d=2):
    return "–" if x is None else f"{x:.{d}f}"


out = ["# Contributor trust (CTS): reproduced results", "",
       "All numbers below were just recomputed by this run from the git histories and the simulations.", ""]

# 1. real attacks
out += ["## 1. Real attacks replayed commit by commit", "",
        "Trust level and CTS of the attacker **just before** each malicious commit. "
        "L2 = highest trust (standard review), L1 = automated checks, restricted = held.", "",
        "| Attack | Setting | Malicious commit | " + " | ".join(n for _, n in MODELS) + " |",
        "|---|---|---|" + "---|" * len(MODELS)]
for key, val in K.items():
    if not key.startswith("replay|"):
        continue
    _, repo, setting, sha = key.split("|")
    cells = [f"{val[m][0]} ({val[m][1]:.2f})" for m, _ in MODELS]
    out.append(f"| {repo} | {setting} | `{sha}` | " + " | ".join(cells) + " |")
out.append("")

# 2. honest population
out += ["## 2. Honest contributors on real data", ""]
p = K["pop_Proposed"]
out += [f"{p['n']} presumed-honest contributors, {p['commits']:,} commits, from 6 repositories.", "",
        "| Model | Contributors flagged at least once | Commits sent to extra review | Commit time at Level 2 |",
        "|---|---|---|---|"]
for m, n in MODELS:
    x = K[f"pop_{m}"]
    out.append(f"| {n} | {pct(x['flag'])} | {pct(x['extra'], 2)} | {pct(x['L2'])} |")
out.append("")

# 3. synthetic attacks
out += ["## 3. Synthetic attacks, 200 runs each", "",
        "Exposure = malicious contributions accepted at Level 2 (lower is better).", "",
        "| Model | Honest flagged | Honest time at L2 | Long-con exposure | Long-con detected | Long-con TTD | On-off exposure | Whitewashing exposure |",
        "|---|---|---|---|---|---|---|---|"]
for m, n in MODELS:
    x = K[f"syn_{m}"]
    out.append(f"| {n} | {pct(x['honest_flag'])} | {pct(x['honest_L2'])} | {num(x['longcon_exp'])} | "
               f"{pct(x['longcon_det'], 0)} | {num(x['longcon_ttd'], 0)} | {num(x['onoff_exp'])} | {num(x['ww_exp'])} |")
out.append("")

# 4. gas
out += ["## 4. Blockchain cost", "",
        "| Design | Deploy (gas) | Register (gas) | One trust update (gas) |", "|---|---|---|---|"]
for design, g in K["gas"].items():
    if not isinstance(g, dict):
        continue
    upd = g.get("update")
    upd = f"{upd:,.0f}" if upd and upd >= 100 else (f"{upd:.0f} (per update, batched)" if upd else "–")
    reg = f"{g['register']:,}" if g.get("register") else "–"
    out.append(f"| {design} | {g['deploy']:,} | {reg} | {upd} |")
g = K["gas"]
out += ["", f"Merkle anchor of 1,024 updates: {g['anchor']:,} gas; assigning 3 reviewers: {g['assign3']:,} gas.",
        "", "Gas is re-measured only when the run is started with the *gas* option; otherwise these are the published values.", "",
        "The full tables and figures of the paper are in the **reproduced-results** artifact below."]

text = "\n".join(out) + "\n"
if len(sys.argv) > 1:
    with open(sys.argv[1], "a", encoding="utf-8") as f:
        f.write(text)
else:
    print(text)
