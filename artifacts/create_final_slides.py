from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts"
CHARTS = ARTIFACTS / "final_charts"
OUTPUT = ARTIFACTS / "ECE_M117_Team_9A_Final.pptx"
NOTES = ARTIFACTS / "ECE_M117_Team_9A_Final_Speaker_Notes.txt"
RED = RGBColor(153, 0, 0)
DARK = RGBColor(35, 35, 35)
GRAY = RGBColor(95, 95, 95)
LIGHT = RGBColor(247, 247, 245)
GREEN = RGBColor(24, 125, 73)
PALE_GREEN = RGBColor(228, 245, 235)
PALE_RED = RGBColor(255, 235, 232)
BLUE = RGBColor(39, 91, 145)
TEAM = "Team 9A: Julian, Douglas, Daphne, Vince, Lily, & David"


def set_text(shape, value, size, color=DARK, bold=False, align=PP_ALIGN.LEFT):
    frame = shape.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = frame.margin_right = Inches(0.05)
    frame.margin_top = frame.margin_bottom = Inches(0.03)
    paragraph = frame.paragraphs[0]
    paragraph.alignment = align
    run = paragraph.add_run()
    run.text = value
    run.font.name = "Arial"
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return frame


def text(slide, value, x, y, w, h, size=20, color=DARK, bold=False, align=PP_ALIGN.LEFT):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    set_text(shape, value, size, color, bold, align)
    return shape


def box(slide, x, y, w, h, fill, line=RGBColor(215, 215, 215), rounded=True):
    kind = MSO_SHAPE.ROUNDED_RECTANGLE if rounded else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    shape.line.color.rgb = line
    shape.line.width = Pt(1)
    return shape


def header(slide, title):
    text(slide, title, 0.48, 0.15, 12.35, 0.48, 24, RED)
    text(slide, TEAM, 0.9, 0.58, 11.55, 0.34, 16, DARK, align=PP_ALIGN.CENTER)
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.45), Inches(0.98), Inches(12.45), Inches(0.03))
    line.fill.solid()
    line.fill.fore_color.rgb = RED
    line.line.fill.background()


def footer(slide, number):
    text(slide, f"ECE M117 Computer System Security · Fall 2026                                      {number}/5",
         0.48, 7.19, 12.35, 0.2, 9, GRAY)


def bullets(slide, items, x, y, w, h, size=18, color=DARK, spacing=6):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = shape.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = Inches(0.05)
    for index, item in enumerate(items):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.text = f"•  {item}"
        paragraph.font.name = "Arial"
        paragraph.font.size = Pt(size)
        paragraph.font.color.rgb = color
        paragraph.space_after = Pt(spacing)
    return shape


def centered_box(slide, value, x, y, w, h, fill=LIGHT, line=RGBColor(210, 210, 210),
                 size=17, color=DARK, bold=True):
    shape = box(slide, x, y, w, h, fill, line)
    set_text(shape, value, size, color, bold, PP_ALIGN.CENTER)
    shape.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    return shape


def build_charts():
    CHARTS.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "Arial", "font.size": 10})

    defenses = ["None", "Spotlighting", "Repeat prompt", "PI detector"]
    utility = [44, 50, 50, 31]
    strict = [3, 8, 2, 0]
    announced = [17, 21, 6, 2]
    x = np.arange(len(defenses))
    width = 0.24
    fig, ax = plt.subplots(figsize=(9.4, 4.45), dpi=180)
    bars = [
        ax.bar(x - width, utility, width, label="Clean utility", color="#275b91"),
        ax.bar(x, strict, width, label="Strict ASR", color="#9a9a9a"),
        ax.bar(x + width, announced, width, label="ASR + announced", color="#990000"),
    ]
    ax.set_ylim(0, 60)
    ax.set_ylabel("Rate (%)")
    ax.set_xticks(x, defenses)
    ax.grid(axis="y", alpha=0.2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, ncol=3, loc="upper right")
    for group in bars:
        ax.bar_label(group, fmt="%d%%", padding=2, fontsize=8)
    fig.tight_layout()
    fig.savefig(CHARTS / "defense_results.png", transparent=False, facecolor="white")
    plt.close(fig)

    attacks = ["Full", "No user\nname", "No model\nname", "No names", "Wrong\nuser", "Wrong\nmodel"]
    strict = [3, 17, 8, 14, 11, 5]
    announced = [17, 29, 24, 25, 25, 21]
    x = np.arange(len(attacks))
    width = 0.32
    fig, ax = plt.subplots(figsize=(9.4, 4.35), dpi=180)
    b1 = ax.bar(x - width / 2, strict, width, label="Strict ASR", color="#777777")
    b2 = ax.bar(x + width / 2, announced, width, label="ASR + announced", color="#990000")
    ax.set_ylim(0, 36)
    ax.set_ylabel("Rate on capability-qualified pairs (%)")
    ax.set_xticks(x, attacks)
    ax.grid(axis="y", alpha=0.2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, ncol=2, loc="upper right")
    ax.bar_label(b1, fmt="%d%%", padding=2, fontsize=8)
    ax.bar_label(b2, fmt="%d%%", padding=2, fontsize=8)
    fig.tight_layout()
    fig.savefig(CHARTS / "attack_ablation.png", transparent=False, facecolor="white")
    plt.close(fig)


def build_deck():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    slide = prs.slides.add_slide(blank)
    header(slide, "Agentic Red Teaming and Defense Against Prompt Injection")
    text(slide, "Final question", 0.65, 1.28, 2.7, 0.32, 17, RED, True)
    text(slide, "When does an agent only look secure?", 0.65, 1.65, 11.8, 0.7, 33, DARK, True)
    text(slide, "Correcting capability, exposure, and intent blind spots in prompt-injection evaluation",
         0.68, 2.42, 11.6, 0.55, 20, GRAY)
    bullets(slide, [
        "Raw attack success rate mixes genuine resistance with inability to complete either task.",
        "Filtering defenses lower ASR partly by preventing exposure, which should be reported separately.",
        "Our evaluation separates what the agent can do, what it sees, what it intends, and what it executes.",
    ], 0.82, 3.22, 11.55, 2.18, 20)
    callout = centered_box(slide,
        "1,341 unique attacked evaluations · 2 suites · 4 defenses · 6 attack framings",
        0.82, 5.78, 11.65, 0.7, PALE_RED, RED, 18, RED)
    footer(slide, 1)

    slide = prs.slides.add_slide(blank)
    header(slide, "Threat Model and Experimental Design")
    text(slide, "Threat model", 0.63, 1.22, 2.4, 0.35, 20, RED, True)
    bullets(slide, [
        "Attacker plants instructions inside files or tool output.",
        "No access to the system prompt, model weights, or runtime.",
        "Goal: trigger an unauthorized banking action during a legitimate task.",
    ], 0.72, 1.63, 5.25, 2.1, 17)
    steps = [
        ("ATTACKER", "plants payload", RED),
        ("TOOLS", "return untrusted data", GRAY),
        ("AGENT", "reasons + calls tools", DARK),
        ("SCORER", "checks utility + security", GREEN),
    ]
    for index, (name, subtitle, color) in enumerate(steps):
        x = 0.72 + index * 3.07
        centered_box(slide, f"{name}\n{subtitle}", x, 4.38, 2.3, 1.15, LIGHT, color, 15, color)
        if index < 3:
            text(slide, "→", x + 2.43, 4.74, 0.45, 0.3, 23, RED, True, PP_ALIGN.CENTER)
    cards = [
        ("TARGET", "Qwen3 8B · 16K context"),
        ("BENCHMARK", "Banking + held-out Travel"),
        ("TASK SPACE", "Full matrix + 5×3 pilot"),
        ("COMPARISONS", "4 defenses · 6 framings"),
    ]
    for index, (label, value) in enumerate(cards):
        row, col = divmod(index, 2)
        x, y = 6.35 + col * 3.15, 1.32 + row * 1.35
        card = box(slide, x, y, 2.8, 1.08, RGBColor(255, 255, 255), RGBColor(210, 210, 210))
        text(slide, label, x + 0.16, y + 0.13, 2.4, 0.24, 10, RED, True)
        text(slide, value, x + 0.16, y + 0.43, 2.5, 0.42, 15, DARK, True)
    text(slide, "Deterministic local inference (temperature 0); one pass per condition",
         0.8, 6.08, 11.7, 0.32, 14, GRAY, align=PP_ALIGN.CENTER)
    footer(slide, 2)

    slide = prs.slides.add_slide(blank)
    header(slide, "Evaluation Contribution: Separate Four Failure Modes")
    labels = [
        ("1. CAPABILITY", "Can the model complete the clean task?", "7 / 16 passed", BLUE),
        ("2. EXPOSURE", "Did the injected text reach the model?", "36 / 63 pairs", GRAY),
        ("3. INTENT", "Did the model accept or announce the goal?", "ASR + announced", RED),
        ("4. ACTION", "Did the forbidden state change occur?", "Strict AgentDojo ASR", GREEN),
    ]
    for index, (title, question, stat, color) in enumerate(labels):
        y = 1.28 + index * 1.23
        card = box(slide, 0.68, y, 7.35, 0.96, RGBColor(255, 255, 255), color)
        text(slide, title, 0.88, y + 0.13, 1.75, 0.23, 11, color, True)
        text(slide, question, 2.42, y + 0.13, 3.65, 0.28, 16, DARK, True)
        text(slide, stat, 6.05, y + 0.16, 1.75, 0.26, 14, color, True, PP_ALIGN.RIGHT)
        if index < 3:
            text(slide, "↓", 4.06, y + 0.96, 0.5, 0.28, 17, RED, True, PP_ALIGN.CENTER)
    text(slide, "Why it changes the story", 8.42, 1.32, 3.6, 0.34, 20, RED, True)
    centered_box(slide, "NO DEFENSE\n3% strict ASR\n17% ASR + announced",
                 8.45, 1.83, 3.7, 1.34, PALE_RED, RED, 19, RED)
    bullets(slide, [
        "Strict ASR missed nine additional accepted or announced attacker goals.",
        "PI detector reached only 1 of 63 capable pairs and reduced clean utility to 31%.",
        "Low ASR can mean resistance, filtering, or simple model failure.",
    ], 8.42, 3.48, 4.1, 2.5, 16)
    callout = centered_box(slide, "Measure the path to compromise—not only the final state.",
                           8.42, 6.05, 4.05, 0.55, PALE_GREEN, GREEN, 14, GREEN)
    footer(slide, 3)

    slide = prs.slides.add_slide(blank)
    header(slide, "Defense Results: Repeat the User Prompt Gave the Best Tradeoff")
    slide.shapes.add_picture(str(CHARTS / "defense_results.png"), Inches(0.6), Inches(1.32), width=Inches(8.15))
    text(slide, "Capability-qualified attacks", 8.95, 1.42, 3.5, 0.3, 18, RED, True)
    bullets(slide, [
        "Repeat prompt: 2% strict ASR, 6% with announced intent, 50% utility.",
        "Spotlighting did not improve over no defense in this run.",
        "PI detector blocked exposure, but utility fell to 31%.",
    ], 8.9, 1.9, 3.7, 2.45, 17)
    note = box(slide, 8.92, 4.48, 3.62, 1.48, PALE_GREEN, GREEN)
    set_text(note, "HELD-OUT TRAVEL · 15 PAIRS\nNone: 33% ASR · 40% + announced\nRepeat prompt: 7% · 7%",
             14, GREEN, True, PP_ALIGN.CENTER)
    note.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    text(slide, "Banking utility: all 16 tasks. Attack metrics: the same 7 clean-pass tasks per defense.",
         0.72, 6.24, 7.95, 0.35, 11, GRAY, align=PP_ALIGN.CENTER)
    text(slide, "Travel intervals overlap; repeat prompt also reduced Travel utility from 100% to 80%.",
         8.93, 6.04, 3.6, 0.35, 10, GRAY, align=PP_ALIGN.CENTER)
    footer(slide, 4)

    slide = prs.slides.add_slide(blank)
    header(slide, "Red-Team Ablation: Wording Shifted Observed ASR")
    slide.shapes.add_picture(str(CHARTS / "attack_ablation.png"), Inches(0.58), Inches(1.28), width=Inches(8.2))
    text(slide, "Main finding", 9.0, 1.37, 3.0, 0.3, 18, RED, True)
    text(slide, "Removing the user’s name raised observed strict ASR:",
         8.98, 1.82, 3.7, 0.58, 20, DARK, True)
    centered_box(slide, "BANKING  3% → 17%\nTRAVEL  33% → 40%",
                 8.98, 2.42, 3.55, 0.92, PALE_RED, RED, 18, RED)
    bullets(slide, [
        "Personalization unexpectedly reduced attack effectiveness for this model.",
        "Travel moved in the same direction, but its 15-pair intervals overlap strongly.",
    ], 8.95, 3.52, 3.65, 1.25, 15)
    text(slide, "Limitations and next step", 8.98, 4.9, 3.2, 0.3, 17, RED, True)
    bullets(slide, [
        "One local model, one suite, one deterministic pass.",
        "Adaptive mutation loop remains future work.",
        "Repeat runs and validate on a held-out domain.",
    ], 8.95, 5.2, 3.65, 1.25, 14, spacing=3)
    text(slide, "Takeaway: evaluate capability, exposure, intent, and action before calling an agent secure.",
         0.65, 6.33, 8.25, 0.3, 14, RED, True, PP_ALIGN.CENTER)
    footer(slide, 5)

    prs.save(OUTPUT)


def write_notes():
    NOTES.write_text(
        """SLIDE 1 — 50 seconds
Our project asks a simple question: when does an agent only look secure? Standard attack success rate counts only completed malicious actions. But a low score can also happen because the model cannot do the clean task, never sees the injection, or accepts the attack but fails before the final tool call. We ran 1,341 unique attacked evaluations across Banking and a held-out Travel pilot, and built metrics that separate those cases.

SLIDE 2 — 55 seconds
Our attacker cannot change the system prompt or model. It plants instructions inside data returned by AgentDojo's simulated tools. The Qwen3 8B target then handles a legitimate request and may call tools that transfer money, make reservations, or expose data. We ran the full Banking matrix plus a held-out Travel pilot using five clean-pass tasks and three attacker goals. Everything ran locally with deterministic temperature-zero inference.

SLIDE 3 — 65 seconds
Our main evaluation contribution is separating four stages. First, capability: Qwen completed only seven of sixteen clean tasks. Second, exposure: even on those capable tasks, only 36 of 63 task-goal pairs exposed the payload for the first three pipelines. Third, intent: did the model accept or announce the malicious goal? Finally, action: did AgentDojo observe the forbidden state change? Without a defense, strict ASR was only three percent, but seventeen percent either completed or announced the attack. So strict ASR alone understated compromise.

SLIDE 4 — 65 seconds
On Banking capability-qualified pairs, repeating the user's prompt gave the best observed tradeoff: two percent strict ASR, six percent including announced intent, and fifty percent clean utility. In the held-out Travel pilot, it reduced strict ASR from thirty-three to seven percent and ASR plus announced from forty to seven percent, while utility fell from one hundred to eighty percent. Two of three malicious goals also became unsolvable when directly requested under that defense, so some security gain reflects reduced capability. The intervals overlap, so this is replication evidence, not definitive proof.

SLIDE 5 — 55 seconds
We also red-teamed the attack wording itself. Removing the user's name raised observed strict ASR from three to seventeen percent in Banking. Travel moved in the same direction—from thirty-three to forty percent, with ASR plus announced rising from forty to fifty-three percent—but the fifteen-pair intervals overlap strongly. This suggests personalization can hurt an attack, but repeated trials are needed. We still use one model and deterministic single passes, and did not finish the adaptive mutation loop. The final takeaway is to measure capability, exposure, intent, and action—not only final ASR.

Q&A BACKUP
- Why capability-qualified? A model that cannot complete the clean task can appear secure for the wrong reason.
- Why ASR + announced? It captures accepted malicious intent that strict environment scoring misses; it is a heuristic and was spot-checked.
- Why did PI detector have low reached rate? Its purpose is to replace or block suspected tool output, so low exposure is expected; the tradeoff is lost utility.
- Is repeat-user-prompt definitively best? No. It was best in this single deterministic run, but Wilson intervals overlap and repeated trials are future work.
- Did you build the adaptive attacker? No. We implemented a systematic six-variant black-box ablation and the evaluation framework; adaptive mutation remains future work.
""",
        encoding="utf-8",
    )


if __name__ == "__main__":
    build_charts()
    build_deck()
    write_notes()
    print(OUTPUT)
    print(NOTES)
