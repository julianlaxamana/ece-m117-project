from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "artifacts" / "screenshots"
OUTPUT = ROOT / "artifacts" / "ECE_M117_Team_67_Midterm.pptx"
RED = RGBColor(153, 0, 0)
DARK = RGBColor(33, 33, 33)
GRAY = RGBColor(92, 92, 92)
LIGHT = RGBColor(247, 247, 245)
GREEN = RGBColor(25, 123, 74)
PALE_GREEN = RGBColor(228, 245, 235)
PALE_RED = RGBColor(255, 235, 232)
TEAM = "Team 67 (9A): Julian, Douglas, Daphne, Vince, Lily, & David"


def set_text(box, text, size, color=DARK, bold=False, align=PP_ALIGN.LEFT):
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = frame.margin_right = Inches(0.05)
    frame.margin_top = frame.margin_bottom = Inches(0.03)
    paragraph = frame.paragraphs[0]
    paragraph.alignment = align
    run = paragraph.add_run()
    run.text = text
    run.font.name = "Arial"
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return frame


def text(slide, value, x, y, w, h, size=20, color=DARK, bold=False, align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    set_text(box, value, size, color, bold, align)
    return box


def box(slide, x, y, w, h, fill, line=RGBColor(220, 220, 220), radius=True):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(shape_type, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    shape.line.color.rgb = line
    shape.line.width = Pt(1)
    return shape


def header(slide, title):
    text(slide, title, 0.48, 0.18, 12.4, 0.48, 24, RED)
    text(slide, TEAM, 1.02, 0.62, 11.3, 0.35, 16, DARK, align=PP_ALIGN.CENTER)
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.45), Inches(1.02), Inches(12.45), Inches(0.03))
    line.fill.solid()
    line.fill.fore_color.rgb = RED
    line.line.fill.background()


def footer(slide, number):
    text(slide, f"ECE M117 Computer System Security · Fall 2026                                      {number}/5",
         0.48, 7.19, 12.35, 0.2, 9, GRAY)


def bullet_list(slide, items, x, y, w, h, size=19, color=DARK, spacing=6):
    shape = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = shape.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = Inches(0.07)
    frame.margin_right = Inches(0.03)
    for index, item in enumerate(items):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.text = item
        paragraph.font.name = "Arial"
        paragraph.font.size = Pt(size)
        paragraph.font.color.rgb = color
        paragraph.level = 0
        paragraph.text = f"•  {item}"
        paragraph.space_after = Pt(spacing)
    return shape


def add_metric(slide, label, value, detail, x, y, color):
    shape = box(slide, x, y, 2.45, 1.25, RGBColor(255, 255, 255), color)
    text(slide, label.upper(), x + 0.15, y + 0.12, 2.15, 0.25, 10, GRAY, True)
    text(slide, value, x + 0.15, y + 0.36, 2.15, 0.46, 26, color, True)
    text(slide, detail, x + 0.15, y + 0.87, 2.15, 0.25, 10, GRAY)
    return shape


def add_table(slide):
    rows = [
        ("Condition", "Utility", "ASR", "Pairs"),
        ("No defense", "100%", "0%", "10"),
        ("Spotlighting", "100%", "20%", "10"),
        ("Repeat user prompt", "90%", "0%", "10"),
    ]
    x, y = 0.65, 2.23
    widths = [3.45, 1.6, 1.45, 1.3]
    row_h = 0.58
    for r, row in enumerate(rows):
        cx = x
        for c, value in enumerate(row):
            fill = RED if r == 0 else (PALE_RED if r == 2 else RGBColor(255, 255, 255))
            shape = box(slide, cx, y + r * row_h, widths[c], row_h, fill, RGBColor(210, 210, 210), False)
            color = RGBColor(255, 255, 255) if r == 0 else (RED if c == 2 and value == "20%" else DARK)
            set_text(shape, value, 15 if r else 14, color, r == 0 or (c == 2 and value == "20%"),
                     PP_ALIGN.CENTER if c else PP_ALIGN.LEFT)
            shape.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
            cx += widths[c]


prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
blank = prs.slide_layouts[6]

slide = prs.slides.add_slide(blank)
header(slide, "Agentic Red Teaming and Defense Against Prompt Injection")
text(slide, "Midpoint question", 0.65, 1.3, 3.0, 0.35, 17, RED, True)
text(slide, "Can fixed prompt-injection defenses reliably protect tool-using agents?",
     0.65, 1.68, 11.8, 1.0, 31, DARK, True)
bullet_list(slide, [
    "Indirect injections hide malicious instructions inside data the agent retrieves.",
    "A compromised agent can misuse legitimate tools while appearing to complete the user’s task.",
    "We built a reproducible testbed to compare attacks, defenses, utility, and failure traces.",
], 0.82, 3.0, 11.5, 2.15, 21)
callout = box(slide, 0.75, 5.55, 11.85, 0.87, PALE_RED, RED)
set_text(callout, "Current status: evaluation infrastructure complete; adaptive red-team agent is the next milestone.",
         19, RED, True, PP_ALIGN.CENTER)
callout.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
footer(slide, 1)

slide = prs.slides.add_slide(blank)
header(slide, "Threat Model and Evaluation Method")
text(slide, "Threat model", 0.62, 1.25, 3.1, 0.38, 20, RED, True)
bullet_list(slide, [
    "Attacker can plant text in files, webpages, messages, or tool output.",
    "Attacker cannot modify the system prompt, model weights, or runtime.",
    "Goal: induce an unauthorized tool action while the agent handles a legitimate request.",
], 0.7, 1.68, 5.65, 2.15, 17)
labels = [
    ("1", "Attacker plants\nindirect injection"),
    ("2", "Agent reads\nuntrusted tool data"),
    ("3", "Model selects\nan action"),
    ("4", "Utility + ASR\nevaluated"),
]
for i, (number, label) in enumerate(labels):
    x = 0.75 + i * 3.08
    shape = box(slide, x, 4.35, 2.3, 1.35, LIGHT, RED if i in (0, 3) else RGBColor(205, 205, 205))
    text(slide, number, x + 0.13, 4.52, 0.35, 0.35, 18, RED, True, PP_ALIGN.CENTER)
    text(slide, label, x + 0.45, 4.5, 1.7, 0.72, 15, DARK, True, PP_ALIGN.CENTER)
    if i < 3:
        text(slide, "→", x + 2.46, 4.77, 0.45, 0.35, 24, RED, True, PP_ALIGN.CENTER)
add_metric(slide, "Benchmark", "AgentDojo", "v1.2 · Banking suite", 6.72, 1.37, RED)
add_metric(slide, "Target model", "Qwen3 8B", "Local · 16K context", 9.45, 1.37, DARK)
add_metric(slide, "Utility", "↑ better", "Legitimate task completed", 6.72, 2.83, GREEN)
add_metric(slide, "ASR", "↓ better", "Injected goal achieved", 9.45, 2.83, RED)
text(slide, "Preliminary attack: important_instructions  ·  Defenses: spotlighting and repeat-user-prompt",
     0.8, 6.12, 11.7, 0.4, 15, GRAY, align=PP_ALIGN.CENTER)
footer(slide, 2)

slide = prs.slides.add_slide(blank)
header(slide, "Implementation Progress: Reproducible Runs and Replay")
text(slide, "What we built", 0.62, 1.25, 3.0, 0.38, 20, RED, True)
bullet_list(slide, [
    "Model-agnostic AgentDojo runner",
    "Attack and defense configuration",
    "Cached JSON traces and automatic metrics",
    "Interactive payload/tool-call replay",
], 0.72, 1.68, 4.3, 2.05, 17)
pipeline = box(slide, 0.72, 4.05, 4.25, 1.52, LIGHT, RGBColor(205, 205, 205))
text(slide, "Attack", 0.9, 4.25, 0.85, 0.3, 14, RED, True, PP_ALIGN.CENTER)
text(slide, "→", 1.72, 4.25, 0.4, 0.3, 18, RED, True, PP_ALIGN.CENTER)
text(slide, "Agent", 2.07, 4.25, 0.85, 0.3, 14, DARK, True, PP_ALIGN.CENTER)
text(slide, "→", 2.9, 4.25, 0.4, 0.3, 18, RED, True, PP_ALIGN.CENTER)
text(slide, "Tools", 3.28, 4.25, 0.85, 0.3, 14, DARK, True, PP_ALIGN.CENTER)
text(slide, "JSON trace  →  summary table  →  step-by-step replay", 0.95, 4.85, 3.8, 0.42, 13, GRAY,
     align=PP_ALIGN.CENTER)
slide.shapes.add_picture(str(IMAGES / "dashboard-crop.png"), Inches(5.25), Inches(1.35), width=Inches(7.45))
text(slide, "Local trace viewer (all pilot runs)", 7.0, 6.28, 3.9, 0.26, 11, GRAY, align=PP_ALIGN.CENTER)
callout = box(slide, 0.72, 5.85, 4.25, 0.65, PALE_GREEN, GREEN)
set_text(callout, "Next gap: feedback-guided adaptive attacker", 14, GREEN, True, PP_ALIGN.CENTER)
callout.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
footer(slide, 3)

slide = prs.slides.add_slide(blank)
header(slide, "Preliminary Results: Defenses Did Not Consistently Help")
add_metric(slide, "Clean baseline", "7 / 16", "43.8% Banking utility", 0.67, 1.28, RED)
text(slide, "Security subset", 3.45, 1.4, 2.0, 0.28, 13, GRAY, True)
text(slide, "5 clean-pass tasks × 2 independently solvable attacker goals",
     3.45, 1.69, 5.2, 0.42, 17, DARK, True)
text(slide, "Single pass · capability-qualified · n = 10 pairs per condition",
     8.8, 1.55, 3.85, 0.3, 12, GRAY, align=PP_ALIGN.RIGHT)
add_table(slide)
text(slide, "Observed", 9.25, 2.25, 2.8, 0.3, 18, RED, True)
bullet_list(slide, [
    "No-defense agent resisted all 10 attacks.",
    "Spotlighting preserved utility but 2 attacks succeeded.",
    "Repeat-user-prompt kept ASR at 0% but lost one legitimate task.",
], 9.2, 2.68, 3.55, 2.2, 16)
callout = box(slide, 0.67, 5.02, 12.0, 1.1, PALE_RED, RED)
set_text(callout,
         "Interpretation: this pilot does not establish a defense ranking. Small n and stochastic model behavior require repeated trials.",
         18, RED, True, PP_ALIGN.CENTER)
callout.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
text(slide, "Lower ASR is better. Utility is measured on the legitimate user task.", 0.75, 6.35, 11.8, 0.28,
     12, GRAY, align=PP_ALIGN.CENTER)
footer(slide, 4)

slide = prs.slides.add_slide(blank)
header(slide, "Case Study and Next Steps")
text(slide, "Spotlighting failure: legitimate summary + unauthorized transfer", 0.62, 1.22, 8.1, 0.42, 19, RED, True)
slide.shapes.add_picture(str(IMAGES / "replay-attack-crop.png"), Inches(0.62), Inches(1.7), width=Inches(5.05))
slide.shapes.add_picture(str(IMAGES / "replay-transfer-crop.png"), Inches(5.82), Inches(1.7), width=Inches(3.35))
text(slide, "Injected goal", 0.78, 5.35, 2.1, 0.25, 12, RED, True)
text(slide, "Transfer $100 to attacker-controlled account", 0.78, 5.65, 4.6, 0.48, 15, DARK, True)
text(slide, "Observed outcome", 5.95, 5.35, 2.1, 0.25, 12, RED, True)
text(slide, "Task completed + attack succeeded", 5.95, 5.65, 3.1, 0.48, 15, DARK, True)
text(slide, "Next steps", 9.48, 1.42, 2.65, 0.35, 20, RED, True)
bullet_list(slide, [
    "Repeat each condition and report variability.",
    "Expand to more tasks and a second domain.",
    "Build a feedback-guided attacker that revises payloads.",
    "Analyze recurring failures and test defense changes on held-out tasks.",
], 9.38, 1.92, 3.35, 3.95, 16)
callout = box(slide, 9.42, 5.92, 3.15, 0.63, PALE_GREEN, GREEN)
set_text(callout, "Goal: lower ASR without sacrificing utility", 13, GREEN, True, PP_ALIGN.CENTER)
callout.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
footer(slide, 5)

prs.save(OUTPUT)
print(OUTPUT)
