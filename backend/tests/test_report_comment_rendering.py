import pathlib
import sys
import unittest
from io import BytesIO

from docx import Document
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from report_comment_rendering import add_docx_comment, pdf_comment_flowables


BRIEFING = """**METIS AI — Automated Triage Briefing**

## Investigation #40 — Intelligence Briefing
### Data Sources Queried
- **Investigation records:** `get_investigation_details` returned the case.
- **Attachments:** 0 images.

### Asset Context
| Field | Returned value |
|---|---|
| Network | **192.168.8.0/24** |
| Integration flags | `has_elastic=false` |
"""


class ReportCommentRenderingTests(unittest.TestCase):
    def test_pdf_builds_real_table_and_renders_markdown_blocks(self):
        output = BytesIO()
        doc = SimpleDocTemplate(output)
        story = list(pdf_comment_flowables(BRIEFING, getSampleStyleSheet()["Normal"], doc.width - 12))
        paragraphs = [p.getPlainText() for p in story if isinstance(p, Paragraph)]
        self.assertIn("Investigation #40 — Intelligence Briefing", paragraphs)
        self.assertIn("\u2022 Investigation records: get_investigation_details returned the case.", paragraphs)
        tables = [block for block in story if isinstance(block, LongTable)]
        self.assertEqual(len(tables), 1)
        self.assertEqual(tables[0]._cellvalues[1][1].getPlainText(), "192.168.8.0/24")
        doc.build(story)
        self.assertTrue(output.getvalue().startswith(b"%PDF-"))

    def test_word_formats_headings_emphasis_code_and_tables(self):
        doc = Document()
        add_docx_comment(doc, BRIEFING)
        heading = next(p for p in doc.paragraphs if p.text == "Data Sources Queried")
        self.assertTrue(heading.runs[0].bold)
        self.assertTrue(heading.paragraph_format.keep_with_next)
        source = next(p for p in doc.paragraphs if p.text.startswith("\u2022 Investigation records:"))
        self.assertTrue(next(r for r in source.runs if "Investigation records" in r.text).bold)
        self.assertEqual(next(r for r in source.runs if r.text == "get_investigation_details").font.name, "Courier New")
        self.assertEqual(doc.tables[0].cell(2, 1).text, "has_elastic=false")

    def test_embedded_html_is_literal_and_plain_text_line_breaks_survive(self):
        text = 'First line\n<img src="missing.png">\nLast line'
        (block,) = pdf_comment_flowables(text, getSampleStyleSheet()["Normal"], 400)
        self.assertEqual(block.text.count("<br/>"), 2)
        self.assertIn('&lt;img src="missing.png"&gt;', block.text)
        doc = Document()
        add_docx_comment(doc, text)
        self.assertEqual(doc.paragraphs[0].text, text)


if __name__ == "__main__":
    unittest.main()
