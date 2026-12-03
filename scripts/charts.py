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
ORANGE = "#f47230"    # certificates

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


def scorecard():
    """One square per host: key exchange on the left, certificates on the right."""
    orgs = ["Amazon", "Anthropic", "Apple", "Cloudflare", "Google", "Microsoft", "OpenAI", "Oracle", "NSA", "CISA"]
    rows = {o: [r for r in DATA["results"] if r["org"] == o and r["reachable"]] for o in orgs}
    widest = max(len(v) for v in rows.values())

    fig = plt.figure(figsize=(8, 4.5), dpi=200)
    fig.text(0.04, 0.925, "Key exchange is mostly post-quantum. Certificates are not.", fontsize=14.5, fontweight="bold")
    fig.text(0.04, 0.872, "One square per host tested: the eight signatory companies, and the NSA and CISA websites.",
             fontsize=8.6, color=TEXT_2)

    def kex_state(r):
        if r["pq_kex_negotiated"]:
            return "pq"
        return "forced" if r["pq_kex_supported"] else "classical"

    def cert_state(r):
        return "pq" if r["pq_auth_ready"] else "classical"

    panels = [
        ("Key exchange (keeps the session secret)", kex_state, 0.165),
        ("Certificates (prove who the server is)", cert_state, 0.585),
    ]
    step = 1.0
    for title, state, left in panels:
        ax = fig.add_axes([left, 0.155, 0.39, 0.685])
        ax.set_xlim(0, widest + 4.2)
        ax.set_ylim(len(orgs) - 0.15, -0.85)
        ax.set_aspect("equal", adjustable="box", anchor="W")
        ax.axis("off")
        ax.text(0, -0.75, title, fontsize=9.2, fontweight="bold", va="bottom")
        for i, org in enumerate(orgs):
            hosts = sorted(rows[org], key=lambda r: {"pq": 0, "forced": 1, "classical": 2}[state(r)])
            for j, r in enumerate(hosts):
                s = state(r)
                x, y, w = j * step + 0.11, i + 0.11, step - 0.22
                if s == "pq":
                    ax.add_patch(FancyBboxPatch((x, y), w, w, boxstyle="round,pad=0,rounding_size=0.12", fc=GOOD, ec="none"))
                elif s == "forced":
                    ax.add_patch(FancyBboxPatch((x, y), w, w, boxstyle="round,pad=0,rounding_size=0.12", fc=WARNING, ec="none"))
                    ax.plot([x + w / 2], [y + w / 2], marker="o", ms=2.6, color=SURFACE)
                else:
                    ax.add_patch(FancyBboxPatch((x + 0.07, y + 0.07), w - 0.14, w - 0.14,
                                                boxstyle="round,pad=0,rounding_size=0.08", fc=SURFACE, ec=CRITICAL, lw=1.5))
            n_pq = sum(1 for r in hosts if state(r) == "pq")
            ax.text(len(hosts) * step + 0.35, i + 0.5, f"{n_pq} of {len(hosts)}", fontsize=8.2, color=TEXT_2, va="center")
            if left < 0.3:
                ax.text(-0.45, i + 0.5, org, fontsize=9.2, va="center", ha="right")

    # Legend: shape and colour together, so colour never carries the meaning alone.
    lg = fig.add_axes([0.04, 0.075, 0.92, 0.05])
    lg.set_xlim(0, 100)
    lg.set_ylim(0, 1)
    lg.axis("off")
    h = 0.62
    wd = h * (0.05 * 4.5) / (0.92 * 8) * 100
    items = [(GOOD, "solid", "Post-quantum"), (WARNING, "dot", "Post-quantum only when the client forces it"), (CRITICAL, "hollow", "Classical only")]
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
    """Four shares of the Tranco top 1,000 hosts that answered."""
    s = DATA["summary"]["tranco1k"]
    n = s["reachable"]
    bars = [
        ("Can do post-quantum\nkey exchange", s["pct_pq_kex_supported"], s["pq_kex_supported"], BLUE),
        ("Pick it even when the client\nlists classical first", s["pct_server_prefers_pq"], s["server_prefers_pq"], BLUE),
        ("Have a P-256 or RSA-2048 key\non the certificate path", s["pct_chain_p256_or_rsa2048"], s["chain_p256_or_rsa2048"], ORANGE),
        ("Have a post-quantum\ncertificate", s["pct_pq_auth_ready"], s["pq_auth_ready"], ORANGE),
    ]
    ys = [0, 1, 2.55, 3.55]

    fig = plt.figure(figsize=(8, 4.5), dpi=200)
    fig.text(0.04, 0.925, f"Tranco top 1,000: {s['pct_pq_kex_supported']:.1f}% post-quantum key exchange, "
             f"{s['pct_pq_auth_ready']:.1f}% post-quantum certificates", fontsize=12.4, fontweight="bold")
    fig.text(0.04, 0.872, f"Share of the {n} domains that answered on port 443 (of {s['targets']:,} on the list).",
             fontsize=8.6, color=TEXT_2)

    ax = fig.add_axes([0.335, 0.13, 0.60, 0.69])
    ax.set_xlim(0, 100)
    ax.set_ylim(4.25, -0.95)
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
    for (label, pct, count, color), y in zip(bars, ys):
        if pct > 0:
            ax.add_patch(Rectangle((0, y - thick / 2), pct, thick, fc=color, ec="none"))
        value = f"{pct:.1f}%"
        detail = f"   {count} of {n}"
        if pct > 80:
            ax.text(pct - 1.5, y, value + detail, fontsize=9.5, fontweight="bold", va="center", ha="right", color=TEXT)
        else:
            t = ax.text(pct + 1.5, y, value, fontsize=9.5, fontweight="bold", va="center", ha="left")
            fig.canvas.draw()
            end = ax.transData.inverted().transform(t.get_window_extent().get_points())[1][0]
            ax.text(end, y, detail, fontsize=8.6, va="center", ha="left", color=TEXT_2)
        ax.text(-2.5, y, label, fontsize=8.8, va="center", ha="right", linespacing=1.25)

    for y, title in [(-0.62, "KEY EXCHANGE"), (1.93, "CERTIFICATES")]:
        ax.text(-2.5, y, title, fontsize=7.6, fontweight="bold", color=TEXT_2, ha="right", va="center")

    fig.text(0.04, 0.03, f"Tranco list {DATA.get('tranco_list_id', '')} · " + SOURCE, fontsize=7.2, color=TEXT_2)
    fig.savefig(OUT / "tranco_breakdown.png")
    plt.close(fig)


if __name__ == "__main__":
    scorecard()
    tranco()
    print("wrote", OUT / "signatories_scorecard.png", "and", OUT / "tranco_breakdown.png")
