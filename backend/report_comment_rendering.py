"""Render saved comment Markdown without interpreting embedded HTML or loading resources."""

from xml.sax.saxutils import escape

from markdown_it import MarkdownIt
from markdown_it.tree import SyntaxTreeNode

from report_context import report_text


_markdown = MarkdownIt("commonmark", {"html": False, "maxNesting": 100}).enable("table")
_breaks = {"softbreak", "hardbreak"}


def _blocks(nodes, depth=0, prefix=""):
    for node in nodes:
        if node.type in {"bullet_list", "ordered_list"}:
            start = int(node.attrGet("start") or 1)
            for number, item in enumerate(node.children, start):
                marker = f"{number}. " if node.type == "ordered_list" else "\u2022 "
                yield from _blocks(item.children, depth + 1, marker)
        elif node.type == "blockquote":
            yield from _blocks(node.children, depth + 1)
        else:
            yield node, depth, prefix
        prefix = ""


def _rows(table):
    return [row.children for section in table.children for row in section.children]


def _inline_html(nodes):
    result = []
    for node in nodes:
        if node.type in _breaks:
            result.append("<br/>")
        elif node.type == "image":
            result.append(_inline_html(node.children))
        elif node.type == "code_inline":
            result.append(f'<font name="Courier">{escape(node.content)}</font>')
        elif node.children:
            content = _inline_html(node.children)
            tag = {"strong": "b", "em": "i"}.get(node.type)
            result.append(f"<{tag}>{content}</{tag}>" if tag else content)
        else:
            result.append(escape(node.content))
    return "".join(result)


def pdf_comment_flowables(text, base_style, width):
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import LongTable, Paragraph, TableStyle

    tree = SyntaxTreeNode(_markdown.parse(report_text(text)))
    header = ParagraphStyle("CommentTableHeader", parent=base_style, fontName="Helvetica-Bold")
    cell_style = ParagraphStyle("CommentTableCell", parent=base_style, spaceAfter=0)

    for node, depth, prefix in _blocks(tree.children):
        if node.type == "table":
            rows = _rows(node)
            data = [
                [Paragraph(_inline_html(cell.children), header if index == 0 else cell_style)
                 for cell in row]
                for index, row in enumerate(rows)
            ]
            table = LongTable(data, colWidths=[width / len(data[0])] * len(data[0]),
                              repeatRows=1, splitInRow=1, hAlign="LEFT", spaceAfter=6)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            yield table
            continue

        style = ParagraphStyle("CommentBlock", parent=base_style,
                               leftIndent=min(depth, 6) * 12, spaceAfter=4)
        if node.type == "heading":
            style.fontName = "Helvetica-Bold"
            style.spaceBefore = 4
        if node.type in {"fence", "code_block"}:
            style.fontName = "Courier"
            content = "<br/>".join(escape(line).replace(" ", "&#160;")
                                   for line in node.content.rstrip("\n").split("\n"))
        elif node.type == "hr":
            from reportlab.platypus import HRFlowable
            yield HRFlowable(width="100%", color=colors.HexColor("#cbd5e1"), spaceAfter=4)
            continue
        else:
            content = _inline_html(node.children)
        yield Paragraph(escape(prefix) + content, style)


def _docx_runs(paragraph, nodes, bold=False, italic=False):
    for node in nodes:
        if node.type in _breaks:
            paragraph.add_run().add_break()
        elif node.children:
            _docx_runs(paragraph, node.children, bold or node.type == "strong", italic or node.type == "em")
        else:
            run = paragraph.add_run(node.content)
            run.bold = bold
            run.italic = italic
            if node.type == "code_inline":
                run.font.name = "Courier New"


def add_docx_comment(doc, text):
    from docx.oxml import OxmlElement
    from docx.shared import Pt

    tree = SyntaxTreeNode(_markdown.parse(report_text(text)))
    for node, depth, prefix in _blocks(tree.children):
        if node.type == "table":
            rows = _rows(node)
            table = doc.add_table(rows=0, cols=len(rows[0]), style="Table Grid")
            for index, cells in enumerate(rows):
                row = table.add_row()
                if index == 0:
                    row._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))
                for cell, source in zip(row.cells, cells):
                    _docx_runs(cell.paragraphs[0], source.children, bold=index == 0)
            continue
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Pt(min(depth, 6) * 12)
        p.paragraph_format.space_after = Pt(4)
        if prefix:
            p.add_run(prefix)
        if node.type in {"fence", "code_block"}:
            p.add_run(node.content.rstrip("\n")).font.name = "Courier New"
        elif node.type == "hr":
            p.add_run("\u2014")
        else:
            if node.type == "heading":
                p.paragraph_format.keep_with_next = True
            _docx_runs(p, node.children, bold=node.type == "heading")
