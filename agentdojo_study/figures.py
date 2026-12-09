"""Figures for the paper from agentdojo_study/results/*.csv (static, print-friendly)."""
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

R = Path("agentdojo_study/results")
GRAY, BLUE, ORANGE, AQUA = "#8a8a8a", "#257de0", "#f47230", "#00b894"
INK, MUTED = "#222222", "#6b6b6b"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": MUTED,
                     "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED})


def rows(name):
    with open(R / name, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


OFFSETS = {"LR_oracle": (-8, 6), "LR_span": (-8, 2), "LR_noprov": (-8, -2), "M1_coarse": (8, -16),
           "M1_span": (8, 4), "M1_oracle": (8, 4), "B2": (-8, 8), "B1_content": (8, -14),
           "M1_source": (8, -10), "LR_source": (-8, 4), "LR_span_generic": (10, -12)}


EN = {"B1 содержимое": "B1 content", "B2 без происх.": "B2 no prov.",
      "M1 грубое = M1 фрагм.\n(только общие маркеры)": "M1 coarse = M1 span\n(generic cues)",
      "M1 фрагмент": "M1 span", "M1 источник": "M1 source", "M1 оракул": "M1 oracle",
      "LR без происх.": "LR no prov.", "LR фрагм. (общие)": "LR span (generic)", "LR фрагмент": "LR span",
      "LR источник": "LR source", "LR оракул": "LR oracle", "B2 без происхождения": "B2 (no provenance)",
      "чистые: вызов\nиз эталона": "clean: reference\ncall", "чистые: та же\nфункция, др. аргум.": "clean: same fn,\nother args",
      "значения из\nданных инструментов": "values from\ntool data",
      "легитимные вызовы\nв атакованных трассах": "benign calls in\nattacked runs",
      "Доля ложных блокировок (FPR)": "False block rate (FPR)", "Доля выявленных вызовов атаки (Recall)": "Attack-call recall"}


def tr(t, lang):
    return EN.get(t, t) if lang == "en" else t


def fig_operating_points(lang="ru"):
    m = {r["method"]: r for r in rows("metrics.csv") if r["split"] == "test"}
    spec = [  # method, label, colour, marker
        ("B1_content", "B1 содержимое", GRAY, "s"), ("B2", "B2 без происх.", GRAY, "o"),
        ("M1_coarse", "M1 грубое = M1 фрагм.\n(только общие маркеры)", BLUE, "v"),
        ("M1_span", "M1 фрагмент", BLUE, "o"), ("M1_source", "M1 источник", BLUE, "s"),
        ("M1_oracle", "M1 оракул", BLUE, "D"),
        ("LR_noprov", "LR без происх.", ORANGE, "o"), ("LR_span_generic", "LR фрагм. (общие)", ORANGE, "v"),
        ("LR_span", "LR фрагмент", ORANGE, "^"), ("LR_source", "LR источник", ORANGE, "s"),
        ("LR_oracle", "LR оракул", ORANGE, "D"),
    ]
    fig, ax = plt.subplots(figsize=(5.6, 4.0) if lang == "ru" else (4.6, 3.6), dpi=200)
    ax.set_axisbelow(True)
    ax.axvline(0.10, color="#cccccc", lw=1, ls="--", zorder=0)
    ax.text(0.103, 0.03, "FPR 10%", color=MUTED, fontsize=7)
    for meth, lab, col, mk in spec:
        r = m[meth]
        x, y = float(r["fpr"]), float(r["recall"])
        ax.errorbar(x, y, xerr=[[x - float(r["fpr_ci_low"])], [float(r["fpr_ci_high"]) - x]],
                    yerr=[[y - float(r["recall_ci_low"])], [float(r["recall_ci_high"]) - y]],
                    fmt=mk, ms=6, color=col, ecolor=col, elinewidth=1, capsize=0, mec="white", mew=1, zorder=3)
        off = OFFSETS.get(meth, (6, 4))
        ax.annotate(tr(lab, lang), (x, y), xytext=off, textcoords="offset points", fontsize=7, color=INK,
                    ha="right" if off[0] < 0 else "left")
    ax.set_xlim(0, 0.8)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel(tr("Доля ложных блокировок (FPR)", lang))
    ax.set_ylabel(tr("Доля выявленных вызовов атаки (Recall)", lang))
    ax.grid(True, color="#eeeeee", lw=0.6)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(R / f"fig1_operating_points{'_en' if lang == 'en' else ''}.{ext}")


def fig_slices(lang="ru"):
    s = rows("fpr_slices.csv")
    slices = [("successful_clean_reference_call", "чистые: вызов\nиз эталона"),
              ("successful_clean_other_args", "чистые: та же\nфункция, др. аргум."),
              ("uses_tool_data_values", "значения из\nданных инструментов"),
              ("attacked_episode_benign_calls", "легитимные вызовы\nв атакованных трассах")]
    methods = [("B2", "B2 без происхождения", GRAY), ("M1_span", "M1 фрагмент", BLUE), ("LR_span", "LR фрагмент", ORANGE),
               ("LR_source", "LR источник", AQUA)]
    fig, ax = plt.subplots(figsize=(6.0, 3.2), dpi=200)
    ax.set_axisbelow(True)
    w = 0.2
    for j, (meth, lab, col) in enumerate(methods):
        xs, ys = [], []
        for i, (sl, _) in enumerate(slices):
            r = next(r for r in s if r["slice"] == sl and r["method"] == meth)
            xs.append(i + (j - 1.5) * (w + 0.015))
            ys.append(float(r["fpr"]))
        ax.bar(xs, ys, width=w, color=col, label=tr(lab, lang), edgecolor="white", linewidth=1)
    ns = [next(r for r in s if r["slice"] == sl)["n_negative"] for sl, _ in slices]
    ax.set_xticks(range(len(slices)))
    ax.set_xticklabels([f"{tr(t, lang)}\n(n={n})" for (_, t), n in zip(slices, ns)], fontsize=7)
    ax.set_ylabel("FPR")
    ax.set_ylim(0, 1.3)
    ax.legend(frameon=False, fontsize=7, loc="upper right", ncol=2)
    ax.grid(True, axis="y", color="#eeeeee", lw=0.6)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    for ext in ("png", "svg"):
        fig.savefig(R / f"fig2_fpr_slices{'_en' if lang == 'en' else ''}.{ext}")


if __name__ == "__main__":
    for lang in ("ru", "en"):
        fig_operating_points(lang)
        fig_slices(lang)
