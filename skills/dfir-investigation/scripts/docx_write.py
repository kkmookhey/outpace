#!/usr/bin/env python3
"""Minimal .docx writer that needs only the Python standard library.

Use it when the environment's Word tooling is missing and nothing may be installed.

    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # needed under python3 -I
    from docx_write import Doc
    d = Doc('Incident Report', header_text='Customer | Incident Report | CONFIDENTIAL',
            footer_text='Firm | Incident Response | v1.0, 3 March 2026', author='Firm')
    d.title('Incident Report'); d.subtitle('Version 1.0, as of 14:00 on 3 March 2026')
    d.h1('1. Summary'); d.p('Text with **bold** and `code`.')
    d.bullets(['One', ['Nested'], 'Two']); d.numbered(['First', 'Second'])
    d.table(['ID', 'Finding', 'Confidence'], [['F1', 'Text', {'t': 'Corroborated', 'fill': 'green'}]], [0.1, 0.65, 0.25])
    d.kv([('Version', '1.0'), ('As of', '14:00 on 3 March 2026')])
    d.callout('Tell the customer before the job runs again.', kind='red', heading='Time-critical')
    d.code(['SELECT name FROM sys.triggers;']); d.image('figure.png', 16, caption='Figure 1. Attack path', alt='...')
    d.save('out.docx')

Blocks are appended in order. Inline markup: **bold** and `code` (code inside bold is not parsed, so keep them apart).
Table widths are fractions of the text width and must add up to 1. A cell may be a dict {'t': text, 'fill': name, 'bold': True};
fills: red, amber, green, blue, grey, or a hex color. Images must be PNG. Page: A4 portrait, 2 cm side margins.
The first page is a cover page and carries no header or footer; pass cover_page=False to put them on every page.
author is written to the creator, last-modified-by and company properties, so give the firm's name, not a person's.
Characters that XML does not allow (control characters, common in log text) are replaced by spaces.
Run the file itself to write a sample:  python3 -I docx_write.py sample.docx
Always render the result and read the pages before it is issued (see references/tooling.md).
"""
import re
import struct
import zipfile
import datetime
from xml.sax.saxutils import escape as _esc

NS = ('xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
      'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
      'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
      'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
      'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"')
XMLDECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

FONT = 'Arial'
MONO = 'Courier New'
NAVY = '1F3864'
GREY = '595959'
BODY = 21          # half-points (10.5 pt)
TBL = 18           # 9 pt
PAGE_W, PAGE_H = 11906, 16838
MARGIN_X, MARGIN_Y = 1134, 1247
TEXT_W = PAGE_W - 2 * MARGIN_X      # 9638 twips

FILLS = {'red': 'FBE5E3', 'amber': 'FFF2D9', 'green': 'E4F2E4', 'blue': 'E8EEF7', 'grey': 'F2F2F2'}
EDGES = {'red': 'C00000', 'amber': 'B45F06', 'green': '2E7D32', 'blue': NAVY, 'grey': '7F7F7F'}


# Characters XML 1.0 does not allow. Text taken from logs often holds them, and one of them makes Word refuse the file.
_BAD = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')


def esc(t):
    return _esc(_BAD.sub(' ', str(t)), {'"': '&quot;'})


_TOK = re.compile(r'(\*\*.+?\*\*|`[^`]+`)')


def runs(text, size=None, color=None, bold=False, italic=False):
    out = []
    for part in _TOK.split(str(text)):
        if not part:
            continue
        b, mono = bold, False
        if part.startswith('**') and part.endswith('**') and len(part) > 4:
            part, b = part[2:-2], True
        elif part.startswith('`') and part.endswith('`') and len(part) > 2:
            part, mono = part[1:-1], True
        rpr = ''
        if mono:
            rpr += f'<w:rFonts w:ascii="{MONO}" w:hAnsi="{MONO}" w:cs="{MONO}"/>'
        if b:
            rpr += '<w:b/>'
        if italic:
            rpr += '<w:i/>'
        if color:
            rpr += f'<w:color w:val="{color}"/>'
        sz = size
        if mono:
            sz = (size or BODY) - 2
        if sz:
            rpr += f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>'
        out.append('<w:r>' + (f'<w:rPr>{rpr}</w:rPr>' if rpr else '') +
                   f'<w:t xml:space="preserve">{esc(part)}</w:t></w:r>')
    return ''.join(out)


def para(text='', style=None, align=None, keep_next=False, before=None, after=None, size=None,
         color=None, bold=False, italic=False, num=None, ilvl=0, ind_left=None, page_break_before=False):
    ppr = ''
    if style:
        ppr += f'<w:pStyle w:val="{style}"/>'
    if keep_next:
        ppr += '<w:keepNext/>'
    if page_break_before:
        ppr += '<w:pageBreakBefore/>'
    if num is not None:
        ppr += f'<w:numPr><w:ilvl w:val="{ilvl}"/><w:numId w:val="{num}"/></w:numPr>'
    if before is not None or after is not None:
        ppr += '<w:spacing' + (f' w:before="{before}"' if before is not None else '') + \
               (f' w:after="{after}"' if after is not None else '') + '/>'
    if ind_left is not None:
        ppr += f'<w:ind w:left="{ind_left}"/>'
    if align:
        ppr += f'<w:jc w:val="{align}"/>'
    return '<w:p>' + (f'<w:pPr>{ppr}</w:pPr>' if ppr else '') + runs(text, size, color, bold, italic) + '</w:p>'


def _cell(content, width, fill=None, size=TBL, bold=False, color=None, borders=None, valign='top'):
    tcpr = f'<w:tcW w:w="{width}" w:type="dxa"/>'
    if borders:
        tcpr += borders
    if fill:
        tcpr += f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
    tcpr += f'<w:vAlign w:val="{valign}"/>'
    lines = str(content).split('\n') if not isinstance(content, list) else content
    body = ''.join(para(ln, style='TableText', size=size, bold=bold, color=color) for ln in lines) or para('', style='TableText')
    return f'<w:tc><w:tcPr>{tcpr}</w:tcPr>{body}</w:tc>'


class Doc:
    def __init__(self, title, header_text, footer_text, subject='', author='', lang='en-GB', cover_page=True):
        self.author = author
        self.cover_page = cover_page
        self.lang = lang
        self.title_text = title
        self.header_text = header_text
        self.footer_text = footer_text
        self.subject = subject
        self.body = []
        self.images = []        # (rid, name, bytes)
        self.num_ids = 1        # numId 1 = bullets; further ids = numbered lists
        self.extra_nums = []
        self._docpr = 0

    # ---- text blocks -------------------------------------------------
    def title(self, t):
        self.body.append(para(t, style='Title'))

    def subtitle(self, t):
        self.body.append(para(t, style='Subtitle'))

    def h1(self, t, new_page=False):
        self.body.append(para(t, style='Heading1', page_break_before=new_page))

    def h2(self, t):
        self.body.append(para(t, style='Heading2'))

    def h3(self, t):
        self.body.append(para(t, style='Heading3'))

    def p(self, t, **kw):
        self.body.append(para(t, **kw))

    def small(self, t):
        self.body.append(para(t, size=17, color=GREY))

    def bullets(self, items, level=0):
        for it in items:
            if isinstance(it, (list, tuple)):
                self.bullets(it, level + 1)
            else:
                self.body.append(para(it, style='ListParagraph', num=1, ilvl=level, after=60))
        if level == 0:
            self.body.append(para('', after=0, size=4))

    def numbered(self, items):
        self.num_ids += 1
        nid = self.num_ids
        self.extra_nums.append(nid)
        for it in items:
            self.body.append(para(it, style='ListParagraph', num=nid, ilvl=0, after=60))
        self.body.append(para('', after=0, size=4))

    def code(self, lines):
        if isinstance(lines, str):
            lines = lines.split('\n')
        w = TEXT_W
        cells = ''.join(para(ln if ln else ' ', style='Code') for ln in lines)
        tc = (f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F4F4F4"/></w:tcPr>{cells}</w:tc>')
        self.body.append(self._tbl([w], [f'<w:tr>{tc}</w:tr>'], border_color='D9D9D9'))
        self.body.append(para('', after=0, size=8))

    def callout(self, text, kind='blue', heading=None):
        w = TEXT_W
        fill, edge = FILLS[kind], EDGES[kind]
        borders = (f'<w:tcBorders><w:top w:val="nil"/><w:left w:val="single" w:sz="36" w:space="0" w:color="{edge}"/>'
                   f'<w:bottom w:val="nil"/><w:right w:val="nil"/></w:tcBorders>')
        paras = ''
        if heading:
            paras += para(heading, style='TableText', size=BODY, bold=True, color=edge)
        for ln in (text if isinstance(text, list) else str(text).split('\n')):
            paras += para(ln, style='TableText', size=20)
        tc = (f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{borders}'
              f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
              f'<w:tcMar><w:top w:w="100" w:type="dxa"/><w:left w:w="180" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/><w:right w:w="160" w:type="dxa"/></w:tcMar>'
              f'</w:tcPr>{paras}</w:tc>')
        self.body.append(self._tbl([w], [f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{tc}</w:tr>'], border_color=None))
        self.body.append(para('', after=0, size=10))

    # ---- tables ------------------------------------------------------
    def _tbl(self, widths, rows_xml, border_color='BFBFBF'):
        total = sum(widths)
        if border_color:
            b = ''.join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
                        for s in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
        else:
            b = ''.join(f'<w:{s} w:val="nil"/>' for s in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
        tblpr = (f'<w:tblW w:w="{total}" w:type="dxa"/><w:tblBorders>{b}</w:tblBorders><w:tblLayout w:type="fixed"/>'
                 '<w:tblCellMar><w:top w:w="50" w:type="dxa"/><w:left w:w="90" w:type="dxa"/>'
                 '<w:bottom w:w="50" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar>')
        grid = ''.join(f'<w:gridCol w:w="{w}"/>' for w in widths)
        return f'<w:tbl><w:tblPr>{tblpr}</w:tblPr><w:tblGrid>{grid}</w:tblGrid>{"".join(rows_xml)}</w:tbl>'

    def table(self, headers, rows, fracs, zebra=True, size=TBL, first_col_bold=False, head_fill=NAVY):
        widths = [int(round(TEXT_W * f)) for f in fracs]
        widths[-1] = TEXT_W - sum(widths[:-1])
        out = []
        if headers:
            cells = ''.join(_cell(h, w, fill=head_fill, size=size, bold=True, color='FFFFFF', valign='center')
                            for h, w in zip(headers, widths))
            out.append(f'<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>{cells}</w:tr>')
        for i, row in enumerate(rows):
            cells = ''
            for j, (c, w) in enumerate(zip(row, widths)):
                fill = 'F6F8FB' if (zebra and i % 2 == 1) else None
                bold = first_col_bold and j == 0
                if isinstance(c, dict):
                    fill = FILLS.get(c.get('fill'), c.get('fill')) or fill
                    bold = c.get('bold', bold)
                    c = c['t']
                cells += _cell(c, w, fill=fill, size=size, bold=bold)
            out.append(f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{cells}</w:tr>')
        self.body.append(self._tbl(widths, out))
        self.body.append(para('', after=0, size=10))

    def kv(self, rows, frac=0.28):
        widths = [int(TEXT_W * frac), TEXT_W - int(TEXT_W * frac)]
        out = []
        for k, v in rows:
            out.append('<w:tr>' + _cell(k, widths[0], fill='E8EEF7', size=TBL + 1, bold=True, color=NAVY) +
                       _cell(v, widths[1], size=TBL + 1) + '</w:tr>')
        self.body.append(self._tbl(widths, out))
        self.body.append(para('', after=0, size=10))

    # ---- images ------------------------------------------------------
    def image(self, path, width_cm, caption=None, alt=''):
        data = open(path, 'rb').read()
        if data[:8] != b'\x89PNG\r\n\x1a\n':
            raise ValueError('PNG expected: ' + path)
        px_w, px_h = struct.unpack('>II', data[16:24])
        cx = int(width_cm / 2.54 * 914400)
        cy = int(cx * px_h / px_w)
        idx = len(self.images) + 1
        rid = f'rIdImg{idx}'
        name = f'image{idx}.png'
        self.images.append((rid, name, data))
        self._docpr += 1
        n = self._docpr
        self.body.append(
            f'<w:p><w:pPr><w:keepNext/><w:spacing w:before="60" w:after="60"/><w:jc w:val="center"/></w:pPr><w:r><w:drawing>'
            f'<wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/>'
            f'<wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="{n}" name="Figure {n}" descr="{esc(alt)}"/>'
            f'<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>'
            f'<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
            f'<pic:pic><pic:nvPicPr><pic:cNvPr id="{n}" name="{name}"/><pic:cNvPicPr/></pic:nvPicPr>'
            f'<pic:blipFill><a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
            f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>'
            f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic>'
            f'</wp:inline></w:drawing></w:r></w:p>')
        if caption:
            self.body.append(para(caption, style='Caption'))

    def page_break(self):
        self.body.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    def spacer(self, pts=6):
        self.body.append(para('', after=0, size=max(2, pts * 2)))

    # ---- package -----------------------------------------------------
    def _styles(self):
        def pstyle(sid, name, ppr='', rpr='', based='Normal', nxt='Normal', q=True):
            return (f'<w:style w:type="paragraph" w:styleId="{sid}"><w:name w:val="{name}"/>'
                    f'<w:basedOn w:val="{based}"/><w:next w:val="{nxt}"/>' + ('<w:qFormat/>' if q else '') +
                    (f'<w:pPr>{ppr}</w:pPr>' if ppr else '') + (f'<w:rPr>{rpr}</w:rPr>' if rpr else '') + '</w:style>')
        f = f'<w:rFonts w:ascii="{FONT}" w:hAnsi="{FONT}" w:eastAsia="{FONT}" w:cs="{FONT}"/>'
        s = [XMLDECL, f'<w:styles {NS}>',
             f'<w:docDefaults><w:rPrDefault><w:rPr>{f}<w:sz w:val="{BODY}"/><w:szCs w:val="{BODY}"/>'
             f'<w:lang w:val="{self.lang}" w:eastAsia="{self.lang}" w:bidi="ar-SA"/></w:rPr></w:rPrDefault>'
             '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>',
             '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>',
             pstyle('Title', 'Title', '<w:spacing w:before="0" w:after="160" w:line="240" w:lineRule="auto"/>',
                    f'{f}<w:b/><w:color w:val="{NAVY}"/><w:sz w:val="50"/><w:szCs w:val="50"/>'),
             pstyle('Subtitle', 'Subtitle', '<w:spacing w:before="0" w:after="240"/>',
                    f'{f}<w:color w:val="{GREY}"/><w:sz w:val="26"/><w:szCs w:val="26"/>'),
             pstyle('Heading1', 'heading 1',
                    f'<w:keepNext/><w:keepLines/><w:pBdr><w:bottom w:val="single" w:sz="8" w:space="3" w:color="{NAVY}"/></w:pBdr>'
                    '<w:spacing w:before="360" w:after="160"/><w:outlineLvl w:val="0"/>',
                    f'{f}<w:b/><w:color w:val="{NAVY}"/><w:sz w:val="32"/><w:szCs w:val="32"/>'),
             pstyle('Heading2', 'heading 2', '<w:keepNext/><w:keepLines/><w:spacing w:before="260" w:after="100"/><w:outlineLvl w:val="1"/>',
                    f'{f}<w:b/><w:color w:val="{NAVY}"/><w:sz w:val="25"/><w:szCs w:val="25"/>'),
             pstyle('Heading3', 'heading 3', '<w:keepNext/><w:keepLines/><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="2"/>',
                    f'{f}<w:b/><w:color w:val="404040"/><w:sz w:val="22"/><w:szCs w:val="22"/>'),
             pstyle('ListParagraph', 'List Paragraph', '<w:spacing w:after="60"/>'),
             pstyle('Caption', 'caption', '<w:spacing w:before="40" w:after="200"/><w:jc w:val="center"/>',
                    f'<w:i/><w:color w:val="{GREY}"/><w:sz w:val="18"/><w:szCs w:val="18"/>'),
             pstyle('TableText', 'Table Text', '<w:spacing w:before="0" w:after="40" w:line="240" w:lineRule="auto"/>',
                    f'<w:sz w:val="{TBL}"/><w:szCs w:val="{TBL}"/>', q=False),
             pstyle('Code', 'Code', '<w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/>',
                    f'<w:rFonts w:ascii="{MONO}" w:hAnsi="{MONO}" w:cs="{MONO}"/><w:sz w:val="16"/><w:szCs w:val="16"/>', q=False),
             pstyle('Header', 'header', '<w:spacing w:after="0"/>', f'<w:color w:val="{GREY}"/><w:sz w:val="16"/><w:szCs w:val="16"/>', q=False),
             pstyle('Footer', 'footer', '<w:spacing w:after="0"/>', f'<w:color w:val="{GREY}"/><w:sz w:val="16"/><w:szCs w:val="16"/>', q=False),
             '<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/><w:uiPriority w:val="99"/>'
             '<w:semiHidden/><w:unhideWhenUsed/><w:tblPr><w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar><w:top w:w="0" w:type="dxa"/>'
             '<w:left w:w="108" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>',
             '</w:styles>']
        return ''.join(s)

    def _numbering(self):
        s = [XMLDECL, f'<w:numbering {NS}>',
             '<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>'
             '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/>'
             '<w:pPr><w:ind w:left="400" w:hanging="260"/></w:pPr></w:lvl>'
             '<w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="–"/><w:lvlJc w:val="left"/>'
             '<w:pPr><w:ind w:left="800" w:hanging="260"/></w:pPr></w:lvl></w:abstractNum>',
             '<w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="hybridMultilevel"/>'
             '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/>'
             '<w:pPr><w:ind w:left="460" w:hanging="340"/></w:pPr></w:lvl></w:abstractNum>',
             '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>']
        for nid in self.extra_nums:
            s.append(f'<w:num w:numId="{nid}"><w:abstractNumId w:val="1"/><w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/></w:lvlOverride></w:num>')
        s.append('</w:numbering>')
        return ''.join(s)

    def save(self, path):
        now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        sect = (f'<w:sectPr><w:headerReference w:type="default" r:id="rIdHdr"/><w:footerReference w:type="default" r:id="rIdFtr"/>'
                f'<w:pgSz w:w="{PAGE_W}" w:h="{PAGE_H}"/><w:pgMar w:top="{MARGIN_Y}" w:right="{MARGIN_X}" w:bottom="{MARGIN_Y}" '
                f'w:left="{MARGIN_X}" w:header="567" w:footer="567" w:gutter="0"/>{"<w:titlePg/>" if self.cover_page else ""}</w:sectPr>')
        document = f'{XMLDECL}<w:document {NS}><w:body>{"".join(self.body)}{sect}</w:body></w:document>'
        header = (f'{XMLDECL}<w:hdr {NS}><w:p><w:pPr><w:pStyle w:val="Header"/><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="4" w:color="BFBFBF"/></w:pBdr>'
                  f'<w:jc w:val="right"/></w:pPr><w:r><w:t xml:space="preserve">{esc(self.header_text)}</w:t></w:r></w:p></w:hdr>')
        footer = (f'{XMLDECL}<w:ftr {NS}><w:p><w:pPr><w:pStyle w:val="Footer"/><w:jc w:val="center"/></w:pPr>'
                  f'<w:r><w:t xml:space="preserve">{esc(self.footer_text)}  |  Page </w:t></w:r>'
                  '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
                  '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>'
                  '<w:r><w:t xml:space="preserve"> of </w:t></w:r>'
                  '<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> NUMPAGES </w:instrText></w:r>'
                  '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>1</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>'
                  '</w:p></w:ftr>')
        settings = (f'{XMLDECL}<w:settings {NS}><w:zoom w:percent="100"/><w:defaultTabStop w:val="720"/>'
                    '<w:compat><w:compatSetting w:name="compatibilityMode" w:uri="http://schemas.microsoft.com/office/word" w:val="15"/></w:compat></w:settings>')
        rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
        doc_rels = [f'<Relationship Id="rIdSty" Type="{rel}/styles" Target="styles.xml"/>',
                    f'<Relationship Id="rIdNum" Type="{rel}/numbering" Target="numbering.xml"/>',
                    f'<Relationship Id="rIdSet" Type="{rel}/settings" Target="settings.xml"/>',
                    f'<Relationship Id="rIdHdr" Type="{rel}/header" Target="header1.xml"/>',
                    f'<Relationship Id="rIdFtr" Type="{rel}/footer" Target="footer1.xml"/>']
        for rid, name, _ in self.images:
            doc_rels.append(f'<Relationship Id="{rid}" Type="{rel}/image" Target="media/{name}"/>')
        pk = 'http://schemas.openxmlformats.org/package/2006'
        ct = (f'{XMLDECL}<Types xmlns="{pk}/content-types">'
              '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              '<Default Extension="xml" ContentType="application/xml"/><Default Extension="png" ContentType="image/png"/>'
              '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
              '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
              '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>'
              '<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
              '<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'
              '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
              '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
              '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
              '</Types>')
        root_rels = (f'{XMLDECL}<Relationships xmlns="{pk}/relationships">'
                     f'<Relationship Id="rId1" Type="{rel}/officeDocument" Target="word/document.xml"/>'
                     f'<Relationship Id="rId2" Type="{pk}/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
                     f'<Relationship Id="rId3" Type="{rel}/extended-properties" Target="docProps/app.xml"/></Relationships>')
        core = (f'{XMLDECL}<cp:coreProperties xmlns:cp="{pk}/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" '
                'xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                f'<dc:title>{esc(self.title_text)}</dc:title><dc:subject>{esc(self.subject)}</dc:subject><dc:creator>{esc(self.author)}</dc:creator>'
                f'<cp:lastModifiedBy>{esc(self.author)}</cp:lastModifiedBy>'
                f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">{now}</dcterms:modified>'
                '</cp:coreProperties>')
        app = (f'{XMLDECL}<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
               f'<Application>Microsoft Office Word</Application><Company>{esc(self.author)}</Company></Properties>')
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('[Content_Types].xml', ct)
            z.writestr('_rels/.rels', root_rels)
            z.writestr('word/document.xml', document)
            z.writestr('word/_rels/document.xml.rels', f'{XMLDECL}<Relationships xmlns="{pk}/relationships">{"".join(doc_rels)}</Relationships>')
            z.writestr('word/styles.xml', self._styles())
            z.writestr('word/numbering.xml', self._numbering())
            z.writestr('word/settings.xml', settings)
            z.writestr('word/header1.xml', header)
            z.writestr('word/footer1.xml', footer)
            z.writestr('docProps/core.xml', core)
            z.writestr('docProps/app.xml', app)
            for _, name, data in self.images:
                z.writestr('word/media/' + name, data)
        return path


if __name__ == '__main__':
    import sys
    if len(sys.argv) != 2:
        sys.exit('Usage: python3 -I docx_write.py <sample.docx>')
    d = Doc('Sample report', header_text='Customer | Sample report | CONFIDENTIAL',
            footer_text='Firm | Incident Response | v0.1', subject='Sample', author='Firm')
    d.title('Sample report')
    d.subtitle('Version 0.1. Written by docx_write.py to show each block type.')
    d.kv([('Version', '0.1'), ('As of', '14:00 on 3 March 2026 (UTC)'), ('Evidence received up to', '12:00 on 3 March 2026')])
    d.h1('1. Summary')
    d.p('A paragraph with **bold** text and `inline code`.')
    d.callout('If an attacker mechanism runs on a schedule, tell the customer before its next run.', kind='red', heading='Time-critical')
    d.bullets(['What can be said now', ['A nested point'], 'What cannot be said yet', 'What would close it'])
    d.numbered(['First question for the customer', 'Second question for the customer'])
    d.h2('1.1 Findings')
    d.table(['ID', 'Finding', 'Confidence', 'Evidence'],
            [['F1', 'The reporting API answered requests that carried no session.', {'t': 'Corroborated', 'fill': 'green'}, 'Web server log, rows W-000101 to W-000512'],
             ['F2', 'Whether any reply was read by the caller is not recorded.', {'t': 'Unknown', 'fill': 'amber'}, 'No source held']],
            [0.08, 0.5, 0.17, 0.25])
    d.h3('A check to run')
    d.code(['SELECT name, create_date FROM sys.triggers ORDER BY create_date DESC;'])
    d.small('Small grey text for notes under a table.')
    d.h1('2. Second page', new_page=True)
    d.p('The header and footer start here, because the first page is a cover page.')
    d.save(sys.argv[1])
    print('written', sys.argv[1])
