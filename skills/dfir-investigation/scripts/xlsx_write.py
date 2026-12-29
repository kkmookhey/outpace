"""Minimal streaming .xlsx writer that needs only the Python standard library.

Use it when the environment's spreadsheet tooling is missing and nothing may be installed.

    import sys, os, datetime
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # needed under python3 -I
    from xlsx_write import Workbook, F, C
    wb = Workbook(title='Attack sequence', creator='Firm')
    sh = wb.sheet('By hour', widths=[20, 14, 14], freeze=(0, 1), autofilter=True)
    sh.header(['Hour', 'Blocked', 'Succeeded'])
    sh.row([datetime.datetime(2026, 3, 3, 9), 12, 3])
    sh.row([datetime.datetime(2026, 3, 3, 10), 40, 0])
    sh.row(['Total', F('SUM(B2:B3)', 52), F('SUM(C2:C3)', 3)], style='totaltext')
    wb.save('out.xlsx')

Arial throughout. Cells may be str, int, float, bool, datetime, None, C(value, style) or F(formula, cached_value).
Text is always written as a string, never as a formula, so attacker-supplied values that begin with = + - @ stay text.
A formula needs its cached value, because the file is not recalculated when written; check_xlsx.py compares the two.
Styles: text, wrap, head, dt, int, bold, boldwrap, title, plain, plainbold, note, band, total, totaltext, and one fill per
outcome with an _int twin: o_succeeded, o_answered, o_notrec, o_blocked, o_failed, o_context, o_note.
Sheet names: at most 31 characters, and none of [ ] * ? / : or a backslash.
Run the file itself to write a sample:  python3 -I xlsx_write.py sample.xlsx
"""
import zipfile, re, datetime, io, os
from xml.sax.saxutils import escape

_bad = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]')
_xesc = re.compile(r'_x([0-9A-Fa-f]{4})_')
EPOCH = datetime.datetime(1899, 12, 30)

def col_letter(i):                       # 0-based
    s = ''
    i += 1
    while i:
        i, r = divmod(i - 1, 26); s = chr(65 + r) + s
    return s

def _txt(v):
    v = _bad.sub(' ', str(v))
    v = _xesc.sub(lambda m: '_x005F_x%s_' % m.group(1), v)
    if len(v) > 32000: v = v[:32000] + '…'
    return escape(v)

# ---- styles: index constants
FILLS = ['FFFFFFFF', 'FF1F3864', 'FFD9E2F3', 'FFF8CBAD', 'FFFFE699', 'FFE7E6E6', 'FFC6E0B4', 'FFF4B084', 'FFDDEBF7', 'FFFFF2CC', 'FFEDEDED']
#          0 none     1 header    2 band      3 succeeded 4 answered  5 notrec    6 blocked   7 failed    8 context   9 note      10 total
S = {}
def _build_styles():
    fonts = ['<font><sz val="10"/><name val="Arial"/><family val="2"/></font>',
             '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/><family val="2"/></font>',
             '<font><b/><sz val="10"/><name val="Arial"/><family val="2"/></font>',
             '<font><b/><sz val="14"/><name val="Arial"/><family val="2"/></font>',
             '<font><i/><sz val="10"/><color rgb="FF595959"/><name val="Arial"/><family val="2"/></font>']
    fills = ['<fill><patternFill patternType="none"/></fill>', '<fill><patternFill patternType="gray125"/></fill>'] + \
            ['<fill><patternFill patternType="solid"><fgColor rgb="%s"/><bgColor indexed="64"/></patternFill></fill>' % c for c in FILLS[1:]]
    borders = ['<border><left/><right/><top/><bottom/><diagonal/></border>',
               '<border><left style="thin"><color rgb="FFBFBFBF"/></left><right style="thin"><color rgb="FFBFBFBF"/></right><top style="thin"><color rgb="FFBFBFBF"/></top><bottom style="thin"><color rgb="FFBFBFBF"/></bottom><diagonal/></border>']
    numfmts = '<numFmts count="2"><numFmt numFmtId="164" formatCode="yyyy\\-mm\\-dd\\ hh:mm:ss"/><numFmt numFmtId="165" formatCode="#,##0"/></numFmts>'
    xfs = []
    def xf(name, font=0, fill=0, border=1, numfmt=0, wrap=False, valign='top', halign=None):
        S[name] = len(xfs)
        al = '<alignment vertical="%s"%s%s/>' % (valign, ' wrapText="1"' if wrap else '', (' horizontal="%s"' % halign) if halign else '')
        xfs.append('<xf numFmtId="%d" fontId="%d" fillId="%d" borderId="%d" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"%s>%s</xf>' % (numfmt, font, fill, border, ' applyNumberFormat="1"' if numfmt else '', al))
    xf('text'); xf('wrap', wrap=True); xf('head', font=1, fill=2, wrap=True, valign='center'); xf('dt', numfmt=164); xf('int', numfmt=165, halign='right')
    xf('bold', font=2); xf('boldwrap', font=2, wrap=True); xf('title', font=3, border=0); xf('plain', border=0, wrap=True); xf('plainbold', font=2, border=0, wrap=True); xf('note', font=4, border=0, wrap=True)
    xf('band', font=2, fill=3, wrap=True); xf('total', font=2, fill=11, numfmt=165, halign='right'); xf('totaltext', font=2, fill=11)
    for name, fill in (('o_succeeded', 4), ('o_answered', 5), ('o_notrec', 6), ('o_blocked', 7), ('o_failed', 8), ('o_context', 9), ('o_note', 10)):
        xf(name, fill=fill, wrap=True)
        xf(name + '_int', fill=fill, numfmt=165, halign='right')
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">%s<fonts count="%d">%s</fonts><fills count="%d">%s</fills><borders count="%d">%s</borders>'
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="%d">%s</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
            % (numfmts, len(fonts), ''.join(fonts), len(fills), ''.join(fills), len(borders), ''.join(borders), len(xfs), ''.join(xfs)))
STYLES_XML = _build_styles()

class F:
    """A formula cell with a cached value: F('SUM(B2:B9)', 123)."""
    def __init__(self, formula, cached, style='total'): self.f, self.v, self.style = formula, cached, style
class C:
    """A cell with an explicit style: C(value, 'bold')."""
    def __init__(self, v, style): self.v, self.style = v, style

class Sheet:
    def __init__(self, wb, name, widths=None, freeze=None, autofilter=False, landscape=True):
        assert len(name) <= 31 and not re.search(r'[\[\]\*\?/\\:]', name), name
        self.wb, self.name, self.widths, self.freeze, self.autofilter = wb, name, widths or [], freeze, autofilter
        self.buf = io.StringIO(); self.r = 0; self.maxc = 0; self.merges = []; self.heights = {}; self.landscape = landscape
        self.filter_row = None
    def row(self, values, style=None, height=None):
        """values: list of str / int / float / datetime / None / C / F. style: default style for text cells in this row."""
        self.r += 1; r = self.r; out = []
        for i, v in enumerate(values):
            if v is None or v == '':
                if style in ('head', 'band', 'total', 'totaltext') or (style and style.startswith('o_')):
                    out.append('<c r="%s%d" s="%d"/>' % (col_letter(i), r, S[style if style != 'total' else 'totaltext']))
                continue
            st = style
            if isinstance(v, C): st, v = v.style, v.v
            ref = '%s%d' % (col_letter(i), r)
            if isinstance(v, F):
                out.append('<c r="%s" s="%d"><f>%s</f><v>%s</v></c>' % (ref, S[v.style], escape(v.f), v.v))
            elif isinstance(v, datetime.datetime):
                d = v - EPOCH; out.append('<c r="%s" s="%d"><v>%.9f</v></c>' % (ref, S['dt'], d.days + d.seconds / 86400.0))
            elif isinstance(v, bool): out.append('<c r="%s" s="%d" t="s"><v>%d</v></c>' % (ref, S[st or 'text'], self.wb.sst('Yes' if v else 'No')))
            elif isinstance(v, (int, float)):
                sn = st if st in ('total',) or (st and st.endswith('_int')) else ('int' if st in (None, 'text', 'wrap', 'int') else st)
                out.append('<c r="%s" s="%d"><v>%s</v></c>' % (ref, S[sn], repr(v) if isinstance(v, float) else v))
            else:
                out.append('<c r="%s" s="%d" t="s"><v>%d</v></c>' % (ref, S[st or 'text'], self.wb.sst(str(v))))
        self.maxc = max(self.maxc, len(values))
        ht = (' ht="%s" customHeight="1"' % height) if height else ''
        self.buf.write('<row r="%d"%s>%s</row>' % (r, ht, ''.join(out)))
        return r
    def header(self, names, height=30):
        r = self.row(names, style='head', height=height); self.filter_row = r; return r
    def merge(self, c1, r1, c2, r2): self.merges.append('%s%d:%s%d' % (col_letter(c1), r1, col_letter(c2), r2))
    def xml(self):
        p = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">']
        p.append('<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>')
        p.append('<dimension ref="A1:%s%d"/>' % (col_letter(max(self.maxc, 1) - 1), max(self.r, 1)))
        if self.freeze:
            c, r = self.freeze
            p.append('<sheetViews><sheetView workbookViewId="0"><pane %s%stopLeftCell="%s%d" activePane="%s" state="frozen"/></sheetView></sheetViews>' % (('xSplit="%d" ' % c) if c else '', ('ySplit="%d" ' % r) if r else '', col_letter(c), r + 1, 'bottomRight' if c and r else ('bottomLeft' if r else 'topRight')))
        else: p.append('<sheetViews><sheetView workbookViewId="0"/></sheetViews>')
        p.append('<sheetFormatPr defaultRowHeight="13.5"/>')
        if self.widths: p.append('<cols>%s</cols>' % ''.join('<col min="%d" max="%d" width="%s" customWidth="1"/>' % (i + 1, i + 1, w) for i, w in enumerate(self.widths)))
        p.append('<sheetData>'); p.append(self.buf.getvalue()); p.append('</sheetData>')
        if self.autofilter and self.filter_row and self.r > self.filter_row:
            p.append('<autoFilter ref="A%d:%s%d"/>' % (self.filter_row, col_letter(self.maxc - 1), self.r))
        if self.merges: p.append('<mergeCells count="%d">%s</mergeCells>' % (len(self.merges), ''.join('<mergeCell ref="%s"/>' % m for m in self.merges)))
        p.append('<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>')
        p.append('<pageSetup paperSize="9" orientation="%s" fitToWidth="1" fitToHeight="0"/>' % ('landscape' if self.landscape else 'portrait'))
        p.append('</worksheet>')
        return ''.join(p)

class Workbook:
    def __init__(self, title='', creator=''):
        self.sheets = []; self.title = title; self.creator = creator; self._sst = {}; self._sst_n = 0
    def sst(self, text):
        i = self._sst.get(text)
        if i is None: i = self._sst[text] = len(self._sst)
        self._sst_n += 1
        return i
    def _sst_xml(self):
        parts = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="%d" uniqueCount="%d">' % (self._sst_n, len(self._sst))]
        for text in self._sst:          # dicts keep insertion order, so position equals index
            t = _txt(text)
            sp = ' xml:space="preserve"' if (t[:1].isspace() or t[-1:].isspace() or '\n' in t) else ''
            parts.append('<si><t%s>%s</t></si>' % (sp, t))
        parts.append('</sst>')
        return ''.join(parts)
    def sheet(self, name, **kw):
        s = Sheet(self, name, **kw); self.sheets.append(s); return s
    def save(self, path):
        n = len(self.sheets); now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              '<Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
              + ''.join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % (i + 1) for i in range(n))
              + '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
              '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>')
        rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>')
        defined = ''.join('<definedName name="_xlnm._FilterDatabase" localSheetId="%d" hidden="1">\'%s\'!$A$%d:$%s$%d</definedName>' % (i, s.name.replace("'", "''"), s.filter_row, col_letter(s.maxc - 1), s.r)
                          for i, s in enumerate(self.sheets) if s.autofilter and s.filter_row and s.r > s.filter_row)
        titles = ''.join('<definedName name="_xlnm.Print_Titles" localSheetId="%d">\'%s\'!$%d:$%d</definedName>' % (i, s.name.replace("'", "''"), s.filter_row, s.filter_row) for i, s in enumerate(self.sheets) if s.filter_row)
        wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><bookViews><workbookView xWindow="0" yWindow="0" windowWidth="28800" windowHeight="16000"/></bookViews><sheets>'
              + ''.join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (escape(s.name), i + 1, i + 1) for i, s in enumerate(self.sheets)) + '</sheets>'
              + (('<definedNames>%s</definedNames>' % (defined + titles)) if (defined or titles) else '') + '<calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>')
        wrels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                 + ''.join('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i + 1, i + 1) for i in range(n))
                 + '<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' % (n + 1)
                 + '<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>' % (n + 2))
        core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                '<dc:title>%s</dc:title><dc:creator>%s</dc:creator><dcterms:created xsi:type="dcterms:W3CDTF">%s</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">%s</dcterms:modified></cp:coreProperties>' % (escape(self.title), escape(self.creator), now, now))
        app = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Excel</Application></Properties>'
        tmp = path + '.tmp'
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            z.writestr('[Content_Types].xml', ct); z.writestr('_rels/.rels', rels); z.writestr('docProps/core.xml', core); z.writestr('docProps/app.xml', app)
            z.writestr('xl/workbook.xml', wb); z.writestr('xl/_rels/workbook.xml.rels', wrels); z.writestr('xl/styles.xml', STYLES_XML); z.writestr('xl/sharedStrings.xml', self._sst_xml())
            for i, s in enumerate(self.sheets): z.writestr('xl/worksheets/sheet%d.xml' % (i + 1), s.xml())
        os.replace(tmp, path)


if __name__ == '__main__':
    import sys
    if len(sys.argv) != 2:
        sys.exit('Usage: python3 -I xlsx_write.py <sample.xlsx>')
    wb = Workbook(title='Sample workbook', creator='Firm')
    rm = wb.sheet('Read me', widths=[26, 90], landscape=False)
    rm.row(['Sample workbook'], style='title')
    rm.row(['Written by xlsx_write.py to show each cell type.'], style='note')
    rm.row([])
    rm.row([C('Outcome', 'plainbold'), C('Meaning', 'plainbold')])
    for name, style, text in (('Blocked', 'o_blocked', 'A control refused it and the record says so.'),
                              ('Failed', 'o_failed', 'It reached the target and the reply shows it did not work.'),
                              ('Answered', 'o_answered', 'The target replied normally; nothing yet shows the action took effect.'),
                              ('Succeeded', 'o_succeeded', 'A record of the effect exists, or the reply pattern has been shown to mean it worked.'),
                              ('Not recorded', 'o_notrec', 'No source held shows the result.')):
        rm.row([C(name, style), C(text, 'wrap')])
    sh = wb.sheet('By hour', widths=[20, 12, 12, 12, 12, 14], freeze=(1, 1), autofilter=True)
    sh.header(['Hour', 'Blocked', 'Failed', 'Answered', 'Succeeded', 'All'])
    data = [(datetime.datetime(2026, 3, 3, 9), 12, 4, 30, 3), (datetime.datetime(2026, 3, 3, 10), 40, 9, 2, 0), (datetime.datetime(2026, 3, 3, 11), 7, 0, 0, 11)]
    for i, (t, b, f, a, s) in enumerate(data):
        r = i + 2
        sh.row([t, b, f, a, s, F('SUM(B%d:E%d)' % (r, r), b + f + a + s)])
    last = len(data) + 1
    sh.row(['Total'] + [F('SUM(%s2:%s%d)' % (c, c, last), sum(d[k] for d in data)) for c, k in (('B', 1), ('C', 2), ('D', 3), ('E', 4))]
           + [F('SUM(F2:F%d)' % last, sum(sum(d[1:]) for d in data))], style='totaltext')
    det = wb.sheet('Detail', widths=[10, 20, 16, 44, 14], freeze=(0, 1), autofilter=True)
    det.header(['Row ID', 'Time', 'Source group', 'What was sent (masked)', 'Outcome'])
    det.row(['W-000001', datetime.datetime(2026, 3, 3, 9, 0, 7), 'Attacker pool A', "=1' OR '1'='1  (kept as text)", C('Blocked', 'o_blocked')])
    det.row(['W-000002', datetime.datetime(2026, 3, 3, 9, 0, 9), 'Source not recorded', 'text not logged (POST body)', C('Not recorded', 'o_notrec')])
    wb.save(sys.argv[1])
    print('written', sys.argv[1])
