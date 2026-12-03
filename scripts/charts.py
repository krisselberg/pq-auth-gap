#!/usr/bin/env python3
"""Draw the two charts in assets/ from web/latest.json.

    python3 -m venv .venv && .venv/bin/pip install matplotlib
    .venv/bin/python scripts/charts.py
"""
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "web" / "latest.json").read_text())
OUT = ROOT / "assets"
OUT.mkdir(exist_ok=True)

SURFACE = "#ffffff"
TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e6e6e6"
GOOD = "#0aac23"      # post-quantum
CRITICAL = "#dc3c3d"  # classical
WARNING = "#fbb315"   # post-quantum only when forced
BLUE = "#257de0"      # key exchange

plt.rcParams.update({
    "font.family": ["Helvetica Neue", "Helvetica", "Arial", "DejaVu Sans"],
    "text.color": TEXT,
    "figure.facecolor": SURFACE,
    "savefig.facecolor": SURFACE,
})

import datetime

_d = datetime.date.fromisoformat(DATA["generated_at"][:10])
DAY = f"{_d.day} {_d:%B %Y}"
SOURCE = f"Scan of {DAY} · code and data: github.com/krisselberg/pq-auth-gap"


WHAT = {
    "login.microsoftonline.com": "Microsoft 365 and Azure sign-in",
    "login.live.com": "personal Microsoft account sign-in",
    "graph.microsoft.com": "Microsoft 365 API",
    "management.azure.com": "Azure management API",
    "api.github.com": "GitHub API",
    "github.com": "GitHub",
    "outlook.office365.com": "Outlook email",
    "objectstorage.us-ashburn-1.oraclecloud.com": "Oracle Cloud file storage",
}


def kex_state(r):
    if r["pq_kex_negotiated"]:
        return "pq"
    return "forced" if r["pq_kex_supported"] else "classical"


def scorecard():
    """One square per site: the key exchange a current browser gets."""
    orgs = ["Amazon", "Anthropic", "Apple", "Cloudflare", "Google", "Microsoft", "OpenAI", "Oracle", "NSA", "CISA"]
    rows = {o: [r for r in DATA["results"] if r["org"] == o and r["reachable"]] for o in orgs}
    widest = max(len(v) for v in rows.values())
    company = [r for r in DATA["results"] if r["cohort"] == "signatory" and r["reachable"]]
    n_pq = sum(1 for r in company if kex_state(r) == "pq")
    missed = [r for r in company if kex_state(r) != "pq"]

    fig = plt.figure(figsize=(8, 4.5), dpi=200)
    fig.text(0.04, 0.925, f"{n_pq} of {len(company)} company sites give a browser a post-quantum key exchange",
             fontsize=13.2, fontweight="bold")
    fig.text(0.04, 0.872, "One square per site tested: the eight companies that signed the statement, and the NSA and CISA websites.",
             fontsize=8.6, color=TEXT_2)

    step = 1.0
    ax = fig.add_axes([0.165, 0.155, 0.39, 0.685])
    ax.set_xlim(0, widest + 4.2)
    ax.set_ylim(len(orgs) - 0.15, -0.85)
    ax.set_aspect("equal", adjustable="box", anchor="NW")
    ax.axis("off")
    for i, org in enumerate(orgs):
        hosts = sorted(rows[org], key=lambda r: {"pq": 0, "forced": 1, "classical": 2}[kex_state(r)])
        for j, r in enumerate(hosts):
            s = kex_state(r)
            x, y, w = j * step + 0.11, i + 0.11, step - 0.22
            if s == "pq":
                ax.add_patch(FancyBboxPatch((x, y), w, w, boxstyle="round,pad=0,rounding_size=0.12", fc=GOOD, ec="none"))
            elif s == "forced":
                ax.add_patch(FancyBboxPatch((x, y), w, w, boxstyle="round,pad=0,rounding_size=0.12", fc=WARNING, ec="none"))
                ax.plot([x + w / 2], [y + w / 2], marker="o", ms=2.6, color=SURFACE)
            else:
                ax.add_patch(FancyBboxPatch((x + 0.07, y + 0.07), w - 0.14, w - 0.14,
                                            boxstyle="round,pad=0,rounding_size=0.08", fc=SURFACE, ec=CRITICAL, lw=1.5))
        n = sum(1 for r in hosts if kex_state(r) == "pq")
        ax.text(len(hosts) * step + 0.35, i + 0.5, f"{n} of {len(hosts)}", fontsize=8.2, color=TEXT_2, va="center")
        ax.text(-0.45, i + 0.5, org, fontsize=9.2, va="center", ha="right")

    # The sites that missed, by name, in the space to the right of the squares.
    x0, y0, dy = 0.565, 0.795, 0.071
    fig.text(x0, y0, f"The {len(missed)} that still give a classical one", fontsize=9.2, fontweight="bold", va="center")
    for k, r in enumerate(missed[:9]):
        y = y0 - (k + 1) * dy
        fig.text(x0, y + 0.014, r["host"], fontsize=7.9, family="monospace", va="center")
        fig.text(x0, y - 0.017, f"{WHAT.get(r['host'], r['org'])} · {r['kex_pq_first']}", fontsize=7.4, color=TEXT_2, va="center")
    if len(missed) > 9:
        fig.text(x0, y0 - 10 * dy, f"and {len(missed) - 9} more", fontsize=7.9, color=TEXT_2, va="center")

    # Legend: shape and colour together, so colour never carries the meaning alone.
    lg = fig.add_axes([0.04, 0.075, 0.92, 0.05])
    lg.set_xlim(0, 100)
    lg.set_ylim(0, 1)
    lg.axis("off")
    h = 0.62
    wd = h * (0.05 * 4.5) / (0.92 * 8) * 100
    items = [(GOOD, "solid", "Post-quantum"), (WARNING, "dot", "Post-quantum only if the visitor refuses everything else"), (CRITICAL, "hollow", "Classical")]
    x = 0
    for color, kind, label in items:
        if kind == "hollow":
            lg.add_patch(Rectangle((x, 0.19), wd, h, fc=SURFACE, ec=color, lw=1.5))
        else:
            lg.add_patch(Rectangle((x, 0.19), wd, h, fc=color, ec="none"))
            if kind == "dot":
                lg.plot([x + wd / 2], [0.5], marker="o", ms=2.4, color=SURFACE)
        lg.text(x + wd + 0.9, 0.5, label, fontsize=8.2, va="center")
        t = lg.text(x + wd + 0.9, 0.5, label, fontsize=8.2, va="center", alpha=0)
        fig.canvas.draw()
        x = lg.transData.inverted().transform(t.get_window_extent().get_points())[1][0] + 3.5
    fig.text(0.04, 0.03, SOURCE, fontsize=7.2, color=TEXT_2)
    fig.savefig(OUT / "signatories_scorecard.png")
    plt.close(fig)


def tranco():
    """Key exchange in the Tranco top 1,000, as shares of the domains that answered."""
    s = DATA["summary"]["tranco1k"]
    n = s["reachable"]
    bars = [
        ("Use the current version\nof secure connections (TLS 1.3)", s["tls13"] / n * 100, s["tls13"]),
        ("Can do a post-quantum\nkey exchange", s["pct_pq_kex_supported"], s["pq_kex_supported"]),
        ("Insist on it even when the\nvisitor lists classical first", s["pct_server_prefers_pq"], s["server_prefers_pq"]),
    ]

    fig = plt.figure(figsize=(8, 4.5), dpi=200)
    fig.text(0.04, 0.925, f"Top 1,000 domains: {s['pct_pq_kex_supported']:.1f}% can do a post-quantum key exchange",
             fontsize=13.2, fontweight="bold")
    fig.text(0.04, 0.872, f"Share of the {n} domains that answered (of {s['targets']:,} on the Tranco list).",
             fontsize=8.6, color=TEXT_2)

    ax = fig.add_axes([0.335, 0.2, 0.50, 0.58])
    ax.set_xlim(0, 100)
    ax.set_ylim(len(bars) - 0.4, -0.6)
    for side in ("top", "right", "bottom"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color("#bdbdbd")
    ax.spines["left"].set_linewidth(0.8)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xticklabels(["0", "25", "50", "75", "100%"], fontsize=8, color=TEXT_2)
    ax.xaxis.grid(True, color=GRID, lw=0.7)
    ax.set_axisbelow(True)
    ax.tick_params(axis="both", length=0)
    ax.set_yticks([])

    thick = 0.42
    for y, (label, pct, count) in enumerate(bars):
        ax.add_patch(Rectangle((0, y - thick / 2), pct, thick, fc=BLUE, ec="none"))
        t = ax.text(pct + 1.5, y, f"{pct:.1f}%", fontsize=9.5, fontweight="bold", va="center", ha="left")
        fig.canvas.draw()
        end = ax.transData.inverted().transform(t.get_window_extent().get_points())[1][0]
        ax.text(end, y, f"   {count} of {n}", fontsize=8.6, va="center", ha="left", color=TEXT_2,
                bbox=dict(fc=SURFACE, ec="none", pad=1.5))
        ax.text(-2.5, y, label, fontsize=8.8, va="center", ha="right", linespacing=1.25)

    fig.text(0.04, 0.03, f"Tranco list {DATA.get('tranco_list_id', '')} · " + SOURCE, fontsize=7.2, color=TEXT_2)
    fig.savefig(OUT / "tranco_breakdown.png")
    plt.close(fig)


if __name__ == "__main__":
    scorecard()
    tranco()
    print("wrote", OUT / "signatories_scorecard.png", "and", OUT / "tranco_breakdown.png")
