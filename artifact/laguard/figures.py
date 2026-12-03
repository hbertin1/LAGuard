"""Matplotlib figures of the empirical analysis (benign client-to-server IATs)."""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

GUIDE_COLOR = "0.35"


def _cdf(ax, values_ms, ls="-", label=None):
    x = np.sort(np.asarray(values_ms, dtype=float))
    x = x[np.isfinite(x)]
    ax.plot(x, np.arange(1, len(x) + 1) / len(x), ls=ls, color="tab:green", label=label, lw=1.2)


def _guides(ax, curves, guides, label_at="point"):
    """Dashed lines marking the CDF values quoted in the text: for each x, a vertical
    line up to F(x) and a horizontal one from the y axis, labelled F(x) in %."""
    ax.figure.canvas.draw()                       # freeze the autoscaled limits
    x0 = ax.get_xlim()[0]
    for name, xs in guides.items():
        v = np.asarray(curves[name], dtype=float)
        v = v[np.isfinite(v)]
        for x in xs:
            y = np.mean(v <= x)
            ax.plot([x, x], [0, y], ls="--", lw=0.8, color=GUIDE_COLOR, zorder=1)
            ax.plot([x0, x], [y, y], ls="--", lw=0.8, color=GUIDE_COLOR, zorder=1)
            ax.plot([x], [y], "o", ms=2.5, color=GUIDE_COLOR, zorder=3)
            if label_at == "right":               # right of the last guide's vertical line
                ax.annotate(f"{100 * y:.0f}%", (max(xs), y), xytext=(4, 0), textcoords="offset points",
                            fontsize=8, color=GUIDE_COLOR, va="center")
            else:                                 # just below-right of the marked point
                ax.annotate(f"{100 * y:.0f}%", (x, y), xytext=(3, -9), textcoords="offset points",
                            fontsize=8, color=GUIDE_COLOR)
    ax.set_xlim(left=x0)


def _style(ax, xlabel):
    ax.set_xlabel(xlabel, fontsize=12)
    ax.set_ylabel("CDF over flows", fontsize=12)
    ax.set_ylim(0, 1.02)
    ax.grid(alpha=0.3)
    ax.tick_params(labelsize=10)


def benign_iat_median(stats, path, guides_ms=(20, 50)):
    """CDF over flows of the median benign client IAT (all flows)."""
    med = stats["median"].to_numpy() * 1e3
    fig, ax = plt.subplots(figsize=(3.4, 2.2), layout="constrained")
    _cdf(ax, med)
    _style(ax, "Median IAT (ms)")
    _guides(ax, {"median": med}, {"median": list(guides_ms)}, label_at="right")
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def benign_iat_worst(stats, path, guides_ms=None):
    """CDF over flows of the worst-case benign client IAT (P99 and maximum)."""
    p99, mx = stats["p99"].to_numpy() * 1e3, stats["max"].to_numpy() * 1e3
    fig, ax = plt.subplots(figsize=(3.4, 2.2), layout="constrained")
    _cdf(ax, p99, label="P99")
    _cdf(ax, mx, ls=":", label="max")
    ax.set_xscale("log")
    _style(ax, "Worst-case IAT (ms)")
    ax.legend(fontsize=9, loc="lower right")
    _guides(ax, {"p99": p99, "max": mx}, guides_ms or {"p99": [200, 1000], "max": [1000]})
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
