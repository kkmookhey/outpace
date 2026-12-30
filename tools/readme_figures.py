#!/usr/bin/env python3
"""Draw the README figures as SVG. Standard library only.

Usage: python3 tools/readme_figures.py            writes docs/img/*.svg
       python3 tools/readme_figures.py --check    exits 1 if a figure on disk differs from what this would write

The numbers come from docs/sample-report.md (the composite clock) and docs/field-guide/README.md (who sees what).
Change them there first, then here. Colours are the validated dark-mode categorical and status steps of the dataviz
reference palette; every mark that carries meaning also carries a text label, so nothing rests on colour alone.
"""
import os
import sys
from html import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'docs', 'img')

SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
BG, PANEL, GRID = '#14181f', '#1c222b', '#2b323c'
INK, INK2, INK3 = '#efefef', '#a8b0ba', '#76808c'
SERIES = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b']   # blue, orange, aqua, yellow, magenta (dark steps)
CRITICAL, WARNING, SERIOUS, GOOD = '#dc3c3d', '#fbb315', '#f18a59', '#0aac23'
BLUE_STRONG, BLUE_PART = '#6aabf1', '#1b64be'


def t(x, y, s, size=13, fill=INK, weight=400, anchor='start', font=SANS, extra=''):
    return ('<text x="%.1f" y="%.1f" font-family="%s" font-size="%s" font-weight="%s" fill="%s" text-anchor="%s"%s>%s</text>'
            % (x, y, font, size, weight, fill, anchor, extra, escape(s)))


def wrap(s, size, width, factor=0.54):
    """Greedy word wrap by an estimated average glyph width (generous, so other platforms' fonts still fit)."""
    per = max(8, int(width / (size * factor)))
    lines, cur = [], ''
    for w in s.split():
        if cur and len(cur) + 1 + len(w) > per:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + ' ' + w).strip()
    if cur:
        lines.append(cur)
    return lines


def svg(w, h, body, title, desc):
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" '
            'aria-labelledby="t d">\n<title id="t">%s</title>\n<desc id="d">%s</desc>\n'
            '<rect width="%d" height="%d" rx="14" fill="%s"/>\n%s\n</svg>\n'
            % (w, h, w, h, escape(title), escape(desc), w, h, BG, '\n'.join(body)))


# ---------------------------------------------------------------- 1. the composite intrusion on one clock

def attack_clock():
    W, H = 1200, 700
    x0, x1, hours = 200, 1160, 96.0
    X = lambda h: x0 + (x1 - x0) * h / hours
    b = [t(40, 54, 'Four days at machine speed', 24, INK, 700),
         t(40, 80, "Three Network Intelligence investigations put on one clock at a fictional bank. "
                   "Hours from the attacker's first request.", 14, INK2)]
    top, bottom = 112, 470
    for d in range(5):
        x = X(d * 24)
        b.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-width="1"/>' % (x, top, x, bottom, GRID))
        b.append(t(x, top - 8, '%d h' % (d * 24), 11, INK3, 400, 'middle'))
        if d < 4:
            b.append(t(X(d * 24 + 12), top - 8, 'Day %d' % (d + 1), 12, INK2, 600, 'middle'))
    lanes = [
        ('Edge', SERIES[0], [(0, 96, 'Probing from in-country residential addresses, then hundreds more worldwide', 0)]),
        ('Identity', SERIES[1], [(1.2, 96, 'Back-office log-in attempts, thousands', 0),
                                 (3.2, 67.5, 'One-time-code flood: tens of thousands of codes', 1)]),
        ('Application', SERIES[2], [(16.75, 65.25, 'Injection through a public lookup the gateway neither blocks nor logs', 0),
                                    (20.7, 71, 'Complaint form makes the bank e-mail disposable mailboxes', 1)]),
        ('Money', SERIES[3], [(36.5, 38.5, 'Static credential walks accounts, largest first', 0)]),
        ('Database', SERIES[4], [(33.3, 86.3, 'Injection runs on the internal messaging database', 0),
                                 (77.1, 89.3, '', 1)]),
    ]
    lane_h, y = 58, top + 10
    for name, colour, bars in lanes:
        b.append('<circle cx="46" cy="%d" r="5" fill="%s"/>' % (y + 20, colour))
        b.append(t(58, y + 25, name, 14, INK, 600))
        for (h0, h1, label, row) in bars:
            by = y + 6 + row * 26
            bx, bw = X(h0), max(6, X(h1) - X(h0))
            b.append('<rect x="%.1f" y="%d" width="%.1f" height="10" rx="4" fill="%s"/>' % (bx, by + 8, bw, colour))
            if not label:
                pass
            elif bx + 8 + len(label) * 6.3 < x1:
                b.append(t(bx, by + 4, label, 11.5, INK2))
            else:
                b.append(t(bx - 8, by + 17, label, 11.5, INK2, 400, 'end'))
        y += lane_h
    # milestones
    def mark(h, yy, label, anchor='start', colour=INK):
        x = X(h)
        b.append('<path d="M%.1f %d l6 6 l-6 6 l-6 -6 z" fill="%s" stroke="%s" stroke-width="2"/>' % (x, yy - 6, colour, BG))
        dx = 10 if anchor == 'start' else -10
        b.append(t(x + dx, yy + 4, label, 11.5, INK, 600, anchor))
    money_y = top + 10 + 3 * lane_h + 40
    mark(38.33, money_y, 'Supplier payment diverted: account swapped, paid, restored within minutes')
    db_y = top + 10 + 4 * lane_h + 46
    # response lane
    ry = top + 10 + 5 * lane_h
    b.append('<circle cx="46" cy="%d" r="5" fill="none" stroke="%s" stroke-width="2"/>' % (ry + 20, INK))
    b.append(t(58, ry + 25, 'Response', 14, INK, 600))
    for h, label, row in [(83, 'First EDR high-severity incident (83 h)', 0), (87.75, 'Staging bypass rule removed', 1),
                          (95.5, 'Servers isolated (95 h)', 2)]:
        x = X(h)
        b.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-width="2"/>' % (x, ry + 2, x, ry + 17 + row * 16, INK))
        b.append(t(x - 6, ry + 13 + row * 16, label, 11.5, INK, 600 if row == 0 else 400, 'end'))
    mark(77, db_y - 6, 'Nightly job makes the login an administrator; OS commands within 10 minutes', 'end', SERIES[4])
    # what the EDR saw
    ey = bottom + 22
    b.append(t(40, ey + 19, 'Endpoint incidents', 14, INK, 600))
    b.append('<rect x="%d" y="%d" width="%.1f" height="28" rx="4" fill="%s"/>' % (x0, ey, X(83) - x0 - 2, PANEL))
    b.append('<rect x="%d" y="%d" width="%.1f" height="28" rx="4" fill="none" stroke="%s" stroke-dasharray="4 4"/>'
             % (x0, ey, X(83) - x0 - 2, GRID))
    b.append(t(x0 + 14, ey + 19, 'None of high severity for 83 hours. Until then the activity was in web, application and database logs.', 12.5, INK2))
    b.append('<rect x="%.1f" y="%d" width="%.1f" height="28" rx="4" fill="%s"/>' % (X(83), ey, x1 - X(83), INK))
    b.append(t((X(83) + x1) / 2, ey + 19, 'First', 12.5, BG, 700, 'middle'))
    # interval tiles
    tiles = [('3 h', 'first request to the one-time-code flood'), ('17 h', 'to the first injected statement that ran'),
             ('< 10 min', 'administrator login to first OS command'), ('6 h', 'first OS command to the first EDR incident'),
             ('83 h', 'first request to the first EDR incident'), ('4 days', 'first request to servers isolated')]
    tw, gap, ty = (W - 80 - 5 * 14) / 6.0, 14, ey + 52
    for i, (big, small) in enumerate(tiles):
        tx = 40 + i * (tw + gap)
        b.append('<rect x="%.1f" y="%d" width="%.1f" height="86" rx="8" fill="%s"/>' % (tx, ty, tw, PANEL))
        b.append(t(tx + 16, ty + 36, big, 26, INK, 700))
        for j, line in enumerate(wrap(small, 12, tw - 30)):
            b.append(t(tx + 16, ty + 58 + j * 15, line, 12, INK2))
    b.append(t(40, H - 12, 'Times are rounded; the money and the links between investigations are illustrative. docs/sample-report.md tags each event with its source.', 11, INK3))
    return svg(W, H, b, 'Four days at machine speed',
               'A timeline of a composite AI-orchestrated intrusion over four days: probing, a one-time-code flood from hour 3, '
               'injection from hour 17, a diverted supplier payment at hour 38, a database login made administrator at hour 77, '
               'operating-system commands within ten minutes, the first EDR incident at hour 83 and isolation at hour 95. '
               'No high-severity endpoint incident was raised for the first 83 hours.')


# ---------------------------------------------------------------- 2. who sees what

def who_sees_what():
    W = 1200
    stages = ['1  Recon and blending in', '2  Breaking in', '3  Identities, lockouts, one-time codes',
              "4  Abusing the application's functions", '5  Owning the database', '6  The egress ladder',
              '7  Cashing out', '8  Burying evidence, surviving containment',
              'C1  Vendor appliance, tenant fan-out', 'C2  From shell to cloud identity', 'C3  Keys for security and AI services', 'C4  The identity provider']
    sensors = ['EDR', 'Proxy, DNS,\nfirewall', 'WAF, load\nbalancer', 'Web, app,\nhost logs', 'Database', 'Identity\nand OTP', 'Cloud\naudit log']
    grid = ['o ◐ ● ◐ o ◐ o', 'o o ◐ ● ◐ o o', 'o o ◐ ● ◐ ● o', 'o ◐ ◐ ● ◐ o o', '◐ o o ◐ ● o o',
            '● ● o o ◐ o o', 'o o o ◐ ● ◐ o', '● ◐ ◐ ◐ ◐ o ◐',
            'o ◐ ◐ ◐ o o o', 'o o o ◐ o ◐ ◐', 'o o o ◐ o ◐ ◐', 'o o o o o ● ◐']
    grid = [g.split() for g in grid]
    left, cw, ch, top, gap = 340, 94, 44, 196, 40
    ncol = len(sensors)

    def row_y(i):
        return top + i * ch + (gap if i >= 8 else 0)
    H = row_y(len(stages)) + 70
    b = [t(40, 54, 'Who sees what', 24, INK, 700),
         t(40, 80, 'What each sensor records at each stage. The EDR records little until the operator runs OS commands on a host it watches.', 14, INK2)]
    lx = 40
    for glyph, label in [('●', 'records it well'), ('◐', 'records part, or only if configured'), ('o', 'little or nothing')]:
        b.append(dot(lx + 10, 112, glyph))
        b.append(t(lx + 28, 117, label, 12.5, INK2))
        lx += 34 + len(label) * 7
    b.append('<rect x="%d" y="%d" width="%d" height="%d" rx="8" fill="none" stroke="%s" stroke-width="2"/>'
             % (left + 4, top - 50, cw - 8, ch * 4 + 56, CRITICAL))
    for j, s_ in enumerate(sensors):
        cx = left + cw * j + cw / 2
        for k, line in enumerate(s_.split('\n')):
            b.append(t(cx, top - 30 + k * 15 - (7 if '\n' not in s_ else 0), line, 12.5, INK, 600, 'middle'))
    b.append(t(46, row_y(8) - 14, 'Cloud and identity track', 12.5, INK3, 700))
    for i, st in enumerate(stages):
        y = row_y(i)
        if i % 2 == 0:
            b.append('<rect x="30" y="%d" width="%d" height="%d" rx="6" fill="%s"/>' % (y, left + cw * ncol - 20, ch, PANEL))
        b.append(t(46, y + 27, st, 13.5, INK, 500))
        for j, g in enumerate(grid[i]):
            b.append(dot(left + cw * j + cw / 2, y + ch / 2, g))
    ax = left + cw * ncol + 22
    b.append(t(ax, top + 18, 'Stages 1 to 4', 13, CRITICAL, 700))
    for k, line in enumerate(['The EDR records', 'little or nothing.', '', 'This is where an', 'intrusion is cheap', 'to stop, in logs', 'many teams sample,', 'keep for days, or', 'never collect.']):
        b.append(t(ax, top + 38 + k * 18, line, 12.5, INK2))
    for k, line in enumerate(['C2, C3: secret reads', 'and token minting', 'are data-access', 'records, off by', 'default.', '', 'C4: identity logs', 'last 7 to 30 days', 'on Entra unless', 'exported.']):
        b.append(t(ax, row_y(8) + 14 + k * 18, line, 12.5, INK2))
    b.append(t(40, H - 22, '1 to 8 and C1 to C3 as in the deployments we investigated, C4 from the providers\' documentation; what a sensor records depends on how it is configured.', 11, INK3))
    return svg(W, H, b, 'Who sees what',
               'A matrix of twelve intrusion stages (eight in the main track, four in a cloud and identity track) against seven sensors. '
               'The EDR records stages 1 to 4 not at all, stage 5 in part, and stages 6 and 8 well. The web, application and '
               'database logs record the early stages. In the cloud track the cloud audit log records part of C2 to C4, and the '
               'identity provider records C4 well for as long as it keeps its logs.')


def dot(cx, cy, g):
    if g == '●':
        return '<circle cx="%.1f" cy="%.1f" r="10" fill="%s"/>' % (cx, cy, BLUE_STRONG)
    if g == '◐':
        return ('<circle cx="%.1f" cy="%.1f" r="9" fill="none" stroke="%s" stroke-width="2"/>'
                '<path d="M%.1f %.1f a9 9 0 0 1 0 18 z" fill="%s"/>' % (cx, cy, BLUE_STRONG, cx, cy - 9, BLUE_STRONG))
    return '<circle cx="%.1f" cy="%.1f" r="9" fill="none" stroke="%s" stroke-width="2"/>' % (cx, cy, INK3)


# ---------------------------------------------------------------- 3. page one of an interim report

def report_page():
    W = 1200
    px, pw = 40, 780
    ix, iw = px + 34, pw - 68
    PAPER, P_INK, P_INK2, P_RULE = '#fbfbf9', '#1d232b', '#56606b', '#dfe3e6'
    b, y = [], 0
    marks = []

    def para(s, size=13, fill=P_INK, weight=400, indent=0, gap=6, width=None):
        nonlocal y
        for line in wrap(s, size, (width or iw) - indent):
            y += size + 5
            b.append(t(ix + indent, y, line, size, fill, weight))
        y += gap

    y = 50
    b.append('<rect x="%d" y="24" width="%d" height="HEIGHT" rx="6" fill="%s"/>' % (px, pw, PAPER))
    b.append(t(ix, y + 22, 'EXAMPLE BANK  ·  INTERIM INVESTIGATION REPORT  ·  VERSION 2.1', 11.5, P_INK2, 700, extra=' letter-spacing="1.2"'))
    y += 30
    para('Position as of 23:40 UTC+4 on 6 March (19:40 UTC), from evidence received up to that time.', 12.5, P_INK2, gap=14)
    # banner
    by = y
    marks.append(('1', by + 30))
    lines = wrap('An attacker reached the payments server on 3 March, copied the file-transfer keys, and left scheduled root jobs '
                 'that were still running at 21:05 on 6 March, the latest record held.', 13.5, iw - 60)
    bh = 34 + 20 * len(lines)
    b.append('<rect x="%d" y="%d" width="%d" height="%d" rx="4" fill="#fbeaea"/>' % (ix, by, iw, bh))
    b.append('<rect x="%d" y="%d" width="5" height="%d" fill="%s"/>' % (ix, by, bh, CRITICAL))
    b.append('<circle cx="%d" cy="%d" r="10" fill="%s"/>' % (ix + 28, by + 24, CRITICAL))
    b.append(t(ix + 28, by + 29, '!', 14, '#ffffff', 800, 'middle'))
    b.append(t(ix + 46, by + 29, 'Not contained.', 15, '#9b1c1c', 800))
    for k, line in enumerate(lines):
        b.append(t(ix + 46, by + 50 + k * 20, line, 13.5, P_INK))
    y = by + bh + 26
    b.append(t(ix, y, 'Summary', 15, P_INK, 800))
    y += 6
    marks.append(('2', y + 14))
    for s in ['The way in was a public mortgage-calculator call that needs no log-in, and an upload function that writes '
              'where the caller says.',
              'On the payments server the attacker ran commands as the system and copied about 6 MB of payment folders. '
              'No logged command changes a payment file. That is not the same as saying no payment was changed.',
              'Still open tonight: the root jobs, one stolen account still logging on every minute, the file-transfer keys '
              'not replaced.']:
        b.append('<circle cx="%d" cy="%d" r="2.6" fill="%s"/>' % (ix + 5, y + 14, P_INK))
        para(s, 13, P_INK, indent=18, gap=4)
    y += 18
    b.append(t(ix, y, 'Do first', 15, P_INK, 800))
    y += 6
    marks.append(('3', y + 14))
    for n, head, body, check in [
            ('1', 'Remove the root jobs on the loan application server.',
             'Copy the job files and the scheduler log, capture memory, isolate, then remove. Do not reset root’s password '
             'first: on the second server the expired password is what stops the jobs.',
             'no new line in the scheduler log for ten minutes.'),
            ('2', 'Disable the service account on the payments server.',
             'Give the core banking interface job its own account first, or the evening batch fails.',
             'no successful log-on by the account after the change.')]:
        b.append('<circle cx="%d" cy="%d" r="10" fill="%s"/>' % (ix + 10, y + 14, P_INK))
        b.append(t(ix + 10, y + 18.5, n, 12, PAPER, 800, 'middle'))
        para(head, 13, P_INK, 700, indent=30, gap=0)
        para(body, 12.5, P_INK2, indent=30, gap=2)
        y += 16
        b.append(t(ix + 30, y, 'Check:', 12.5, '#0b6b3a', 800))
        b.append(t(ix + 80, y, check, 12.5, P_INK))
        y += 16
    y += 12
    marks.append(('4', y + 22))
    cols = ['Can be said now', 'Cannot be said yet', 'What would close it']
    rows = [('The payments and loan servers were compromised.', 'That it is contained.',
             'Root jobs removed and checked; accounts reset.'),
            ('File-transfer keys and payment files were sent out.', 'That no payment was changed.',
             'Reconciliation with the banks, 1 to 6 March.')]
    cw = iw / 3.0
    b.append('<rect x="%d" y="%d" width="%d" height="30" fill="#eef1f3"/>' % (ix, y, iw))
    for j, c in enumerate(cols):
        b.append(t(ix + 10 + j * cw, y + 20, c, 12.5, P_INK, 800))
    y += 30
    for r in rows:
        cells = [wrap(c, 12.5, cw - 22) for c in r]
        hgt = 14 + 17 * max(len(c) for c in cells)
        for j, c in enumerate(cells):
            for k, line in enumerate(c):
                b.append(t(ix + 10 + j * cw, y + 21 + k * 17, line, 12.5, P_INK))
        y += hgt
        b.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s"/>' % (ix, y, ix + iw, y, P_RULE))
    for j in (1, 2):
        b.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s"/>' % (ix + j * cw, y - 30 - 2 * 48, ix + j * cw, y, P_RULE))
    y += 34
    H = y + 50
    b[0] = b[0].replace('HEIGHT', str(y - 24))
    # annotations
    notes = {'1': ('The position, first', 'One word for where it stands, then the one fact that matters most.'),
             '2': ('Facts, each with its limit', 'A number and a time in every bullet. The limit sits next to the fact it limits.'),
             '3': ('Actions a team can run tonight', 'The order, the trap an experienced responder knows, and a Check the customer can see.'),
             '4': ('Closure wording on page one', "So that 'contained' is never read as 'closed'.")}
    ax = px + pw + 34
    for k, yy in marks:
        head, body = notes[k]
        b.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.5" stroke-dasharray="3 4"/>'
                 % (px + pw - 6, yy, ax - 4, yy, INK3))
        b.append('<circle cx="%d" cy="%d" r="12" fill="%s"/>' % (ax + 10, yy, SERIES[0]))
        b.append(t(ax + 10, yy + 4.5, k, 12.5, '#ffffff', 800, 'middle'))
        b.append(t(ax + 32, yy + 5, head, 14, INK, 700))
        for j, line in enumerate(wrap(body, 12.5, W - ax - 70)):
            b.append(t(ax + 32, yy + 25 + j * 17, line, 12.5, INK2))
    b.append(t(ax, H - 60, 'Page one of an interim report, as the', 12.5, INK2))
    b.append(t(ax, H - 42, 'dfir-report-writing skill lays it out.', 12.5, INK2))
    b.append(t(ax, H - 24, 'Fictional bank, made-up figures.', 11, INK3))
    return svg(W, H, b, 'Page one of an interim incident report',
               'A mock first page of an interim report for a fictional bank: a Not contained banner, three summary bullets, two '
               'numbered actions each with a Check line, and a table of what can be said, what cannot yet be said, and what '
               'would close it, with annotations explaining each part.')


# ---------------------------------------------------------------- 4. the scanner's real output, abridged

HUNT = [
    ('p', '$ python3 hunt.py sample-incident'),
    ('', 'ioc_scan: feed outpace 1.0.0, updated 2026-12-29: 63 indicators, 61 searched'),
    ('', 'Read 12 files and 1 archive member, 3.2 KB in 0.0 s (1 binary or UTF-16, searched with NUL bytes removed). Not read: 1.'),
    ('', ''),
    ('c', 'PRIMARY, found: attacker-controlled or campaign-specific. Each one needs an investigation.'),
    ('i', '  ip-01    2.59.152.24      4 hits in 2 files   2026-03-02 09:01:00 to 2026-03-02 09:15:01'),
    ('', '           Orchestration relay, perimeter appliance exploitation, credential spraying. Block in and out.'),
    ('i', '  dom-01   c2.seuiyght.top  1 hit in 1 file     at 2026-03-02 09:05:02'),
    ('', '           CDN-fronted HTTPS command and control. Sinkhole; block by SNI. Do not block the CDN\'s addresses.'),
    ('i', '  file-03  zroot.aspx       1 hit in 1 file; 1 file with this name   at 2026-03-02 09:06:30'),
    ('', '           Second, minimal web shell with a bland name, written to a sibling directory. One shell means look for its sibling.'),
    ('m', '  ... 13 more'),
    ('', ''),
    ('w', 'CONTEXT, found: shared services, generic techniques, patterns prone to false positives. Read before acting.'),
    ('i', '  enc-02   %u0027           1 hit in 1 file     at 2026-03-02 09:00:07'),
    ('', '           IIS-style Unicode encoding of a single quote, used to carry SQL injection past a WAF. Check the response.'),
    ('m', '  ... 6 more'),
    ('', ''),
    ('', 'NOT FOUND: 37 indicators searched and not found.'),
    ('s', 'NOT READ, so not cleared (1):'),
    ('', '  sample-incident/evidence/disk-image.7z: 7z archive: extract it first'),
    ('', 'Times are copied as written in each log. Time zones differ between sources and were not converted.'),
    ('', ''),
    ('b', 'Result: at least one primary indicator found. Treat each as a lead: preserve the logs, then investigate.'),
    ('p', '$ echo $?'),
    ('', '1'),
]


def hunt_output():
    W, lh, top = 1200, 19, 62
    H = top + lh * len(HUNT) + 40
    b = ['<rect x="0" y="0" width="%d" height="40" rx="14" fill="%s"/>' % (W, PANEL),
         '<rect x="0" y="26" width="%d" height="14" fill="%s"/>' % (W, PANEL)]
    for i, c in enumerate(['#ec6a5e', '#f4bf4f', '#61c554']):
        b.append('<circle cx="%d" cy="20" r="6.5" fill="%s"/>' % (26 + i * 22, c))
    b.append(t(W / 2, 25, 'hunt.py on the made-up sample it writes for you  ·  abridged', 12.5, INK2, 500, 'middle'))
    colours = {'p': GOOD, 'c': CRITICAL, 'w': WARNING, 's': SERIOUS, 'm': INK3, 'b': INK}
    for k, (kind, line) in enumerate(HUNT):
        y = top + 12 + k * lh
        if kind == 'i':
            ident, rest = line[:11], line[11:]
            b.append('<text x="28" y="%d" font-family="%s" font-size="13" xml:space="preserve"><tspan fill="%s" font-weight="700">%s</tspan>'
                     '<tspan fill="%s">%s</tspan></text>' % (y, MONO, BLUE_STRONG, escape(ident), INK, escape(rest)))
        else:
            weight = 700 if kind in 'cwsb' else 400
            b.append('<text x="28" y="%d" font-family="%s" font-size="13" font-weight="%d" fill="%s" xml:space="preserve">%s</text>'
                     % (y, MONO, weight, colours.get(kind, INK2), escape(line)))
    return svg(W, H, b, 'Scanner output',
               'Abridged output of hunt.py on its made-up sample incident: primary indicators found with counts and times, context '
               'indicators, the count of indicators not found, one file not read, and exit code 1.')


FIGURES = {'attack-clock.svg': attack_clock, 'who-sees-what.svg': who_sees_what,
           'report-page-one.svg': report_page, 'hunt-output.svg': hunt_output}


def main(argv):
    check = argv == ['--check']
    if argv and not check:
        print(__doc__)
        return 2
    stale = []
    os.makedirs(OUT, exist_ok=True)
    for name, fn in FIGURES.items():
        path = os.path.join(OUT, name)
        new = fn()
        old = open(path, encoding='utf-8').read() if os.path.exists(path) else None
        if check:
            if old != new:
                stale.append(name)
        elif old != new:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(new)
            print('wrote docs/img/%s' % name)
    if check:
        print('figures: %s' % ('stale: ' + ', '.join(stale) if stale else 'current'))
        return 1 if stale else 0
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
