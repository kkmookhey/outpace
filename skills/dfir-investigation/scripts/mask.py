#!/usr/bin/env python3
"""Masking helpers for extractors, and a classifier for injected SQL text. Standard library only.

Mask when you extract, not when you write the report: then nothing private reaches a workbook, a facts file or
your own tool output in the first place.

    import sys, os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # needed under python3 -I
    from mask import mask, mask_url, mask_payload, shape, sql_class, csv_writer

    mask(text)          e-mail addresses and digit runs of six or more are replaced; white space collapsed; cut to n characters
    mask_url(text)      for a path, query string, referrer or header: also hides the values of password-, token- and
                        session-like fields (ctl00$txtPassword=, access_token=, "pwd": "...", ;jsessionid=, cookies),
                        credentials after Bearer or Basic, and long hex strings, and keeps the path readable
    mask_payload(text)  for attack text: what mask_url hides, plus literals compared with user or password columns and
                        token-like strings
    shape(text)         letters become a or A and digits become 9, so a value's form can be shown without its content
    sql_class(text)     a plain-words class for injected SQL text (first match wins), for the "technique" column
    csv_writer(fh)      csv.writer for output tables: a text cell that starts with = + - @, a tab or a carriage return
                        gets a leading apostrophe, so a spreadsheet shows attacker-supplied text instead of running it

These are helpers, not a guarantee. Names and free text have no shape a pattern can catch: withhold whole fields that can
hold a person's input, and run privacy_scan.py on every output. A field's value is withheld to the end a pattern can
see: a quoted value to its closing quote, any other value to the next &, ; or space. So words after a space in an
unquoted value stay visible, and where the end is unclear more is withheld, not less.

Run the file itself for a self-test:  python3 -I mask.py --self-test
"""
import csv, re

_em = re.compile(r'[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+')
_dg = re.compile(r'(?<![A-Za-z0-9.])\d{6,}(?![A-Za-z0-9.])')
_hex = re.compile(r'(?i)\b(?:0x)?[0-9a-f]{20,}\b')
_tok = re.compile(r'[A-Za-z0-9+/_\-]{32,}={0,2}')
_usr = re.compile(r"(?i)\b(user(?:login|name|email|_name)?|login(?:name)?|e-?mail|name|pass(?:word)?\w*)\b(\s*(?:=|like|in\s*\(|<>|!=)\s*N?)'[^']{1,200}'")
# A field name that holds a secret, with a prefix such as ctl00$txt, access_ or new.
_NAME = r"""(?:
        [a-z0-9_.$\[\]-]{0,60}?(?:password|passwd|passwort|passphrase|pwd|token|secret|api[_-]?key|credential|cvv|cvc)[a-z0-9_\[\]-]*
      | (?:[a-z0-9]{0,40}[$_.\[\]-]){0,6}(?:txt|tb|new|old|confirm|current|user|access|refresh|client|login|account|reset|csrf|xsrf|php|aspx|x-)?
        (?:pass|pin|otp|auth|session|sess|jsessionid|captcha)[a-z0-9_\[\]-]*
    )"""
# A quoted value, with its escapes: "...", '...', or \"...\" inside a string that holds escaped JSON.
_QUOTED = r"""(?: "(?:[^"\\]|\\.)*"? | '(?:[^'\\]|\\.)*'? | \\["'](?:\\\\(?:\\.|.)|(?!\\["']).)*(?:\\["'])? )
              [^\s&;,}\]]*"""      # and anything glued to its closing quote, in case the quote did not end the value
_SCHEMES = r'(?:bearer|basic|negotiate|ntlm|digest)'

# Pass 1: quoted values of named fields, which end at their own closing quote, and the number, true, false or null
# of a JSON field whose name is quoted. Run first, so no later pass can run across a closing quote into them.
_qfield = re.compile(r"""(?ix)
    (?<![a-z0-9])
    (?: (?P<q>\\?["'])""" + _NAME + r"""(?P=q)\s*:\s*(?P<v1>""" + _QUOTED + r"""
                  |(?:-?\d+(?:\.\d+)?(?:e[+-]?\d+)?|true|false|null)(?=\s*(?:[,}\]]|\Z)))
      | """ + _NAME + r"""\s*(?:=|:|%3d)\s*(?P<v2>""" + _QUOTED + r""")
    )
""")
# Pass 2: every named field, its value up to & ; or a space, an auth scheme and its credential included.
_par = re.compile(r"""(?ix)
    (?<![a-z0-9])
    (""" + _NAME + r""")                                 # 1: the field name
    (\s*\\?["']?\s*(?:=|:|%3d)\s*)                       # 2: = or : or %3D, with a closing quote of a JSON name
    (                                                   # 3: the value
        <value\ withheld>[^&\s;,}\]"'\\]*                # already withheld by pass 1, with anything glued to it
      | """ + _QUOTED + r"""                            # quoted
      | [^&\s;]*?(?:""" + _SCHEMES + r"""(?:\s|\+|%20)+)+[^&\s;]+   # auth schemes and the credential, whatever is in front
      | [^&\s;]+                                        # or up to & ; or a space
    )
""")
_SCHEME = re.compile(r'(?i)(?:' + _SCHEMES + r'(?:\s|\+|%20)+)+')
# Pass 3: credentials after a scheme word that no field name introduces.
_auth = re.compile(r'(?i)(?:\b|(?<=%3d))((?:' + _SCHEMES + r'(?:\s|\+|%20)+)*' + _SCHEMES + r')((?:\s|\+|%20)+)(?!<value withheld>)[^\s&;]{8,}')
_TRAIL = re.compile(r'[,}\]]+\Z')
_PLAIN = re.compile(r'(?:[+-]?\d+(?:\.\d+)?|-)\Z')         # a number such as -240, or the lone - of an empty log field
_ws = re.compile(r'\s+')


def _cut(s, n):
    s = _ws.sub(' ', s).strip()
    return s if len(s) <= n else s[:n - 1] + '…'


def mask(s, n=300):
    """Mask e-mail addresses and digit runs of six or more; collapse white space; cut to n characters."""
    s = _em.sub('<e-mail>', s or '')
    s = _dg.sub(lambda m: '<%d digits>' % len(m.group(0)), s)
    return _cut(s, n)


def _quoted(v):
    """A quoted value withheld, its quotes kept; None if v is not quoted."""
    for q in ('\\"', "\\'", '"', "'"):
        if v.startswith(q):
            return q + '<value withheld>' + (q if len(v) >= 2 * len(q) and v.endswith(q) else '')
    return None


def _withhold_quoted(m):
    v = m.group('v1') or m.group('v2')
    return m.group(0)[:len(m.group(0)) - len(v)] + (_quoted(v) or '<value withheld>')


def _withhold(m):
    v = m.group(3)
    if v == '<value withheld>':
        return m.group(0)
    if v.startswith('<value withheld>'):
        return m.group(1) + m.group(2) + '<value withheld>'
    scheme = _SCHEME.match(v)
    if scheme and m.group(1).lower().endswith(('authorization', 'token')):   # keep the scheme name, never the credential
        return m.group(1) + m.group(2) + scheme.group(0) + '<value withheld>'
    quoted = _quoted(v)
    if quoted:
        return m.group(1) + m.group(2) + quoted
    tail = _TRAIL.search(v) if '"' in m.group(2) or "'" in m.group(2) else None   # after a quoted name, keep a closing brace
    return m.group(1) + m.group(2) + '<value withheld>' + (tail.group(0) if tail and tail.start() else '')


def _secrets(s):
    s = _qfield.sub(_withhold_quoted, s)         # 1: quoted values of named fields, each to its own closing quote
    s = _par.sub(_withhold, s)                   # 2: the other named fields, to the next & ; or space
    return _auth.sub(lambda m: m.group(1) + m.group(2) + '<value withheld>', s)   # 3: credentials on their own


def mask_url(s, n=300):
    """Mask a path, query string, referrer or header: values of secret-looking fields, credentials after Bearer or Basic,
    e-mail addresses, long hex strings and digit runs. Long path segments are kept, so the path stays readable."""
    s = _secrets(s or '')
    s = _em.sub('<e-mail>', s)
    s = _hex.sub(lambda m: '<hex, %d characters>' % len(m.group(0)), s)
    s = _dg.sub(lambda m: '<%d digits>' % len(m.group(0)), s)
    return _cut(s, n)


def mask_payload(s, n=300):
    """Mask attack text: values of secret-looking fields, literals compared with user or password columns, e-mail
    addresses, long hex strings, token-like strings and digit runs."""
    s = _secrets(s or '')
    s = _usr.sub(lambda m: m.group(1) + m.group(2) + "'<value>'", s)
    s = _em.sub('<e-mail>', s)
    s = _hex.sub(lambda m: '<hex, %d characters>' % len(m.group(0)), s)
    s = _tok.sub(lambda m: '<token, %d characters>' % len(m.group(0)), s)
    s = _dg.sub(lambda m: '<%d digits>' % len(m.group(0)), s)
    return _cut(s, n)


def shape(s, n=60):
    """Show the form of a value without its content: letters become a or A, digits become 9, long runs are counted."""
    t = re.sub(r'[a-z]', 'a', re.sub(r'[A-Z]', 'A', re.sub(r'\d', '9', str(s))))
    t = re.sub(r'[^\x00-\x7f]', 'u', t)
    t = re.sub(r'(.)\1{3,}', lambda m: '%s{%d}' % (m.group(1), len(m.group(0))), t)
    return t if len(t) <= n else t[:n - 1] + '…'


def csv_safe(value):
    """A cell that a spreadsheet shows and does not run: text that starts with = + - @, a tab or a carriage return gets a
    leading apostrophe, unless it is a plain number such as -240 or the lone - of an empty log field."""
    if isinstance(value, str) and value[:1] in ('=', '+', '-', '@', '\t', '\r') and not _PLAIN.match(value):
        return "'" + value
    return value


class _SafeWriter(object):
    def __init__(self, fh, **kw):
        self._w = csv.writer(fh, **kw)

    def writerow(self, row):
        return self._w.writerow([csv_safe(v) for v in row])

    def writerows(self, rows):
        for row in rows:
            self.writerow(row)


def csv_writer(fh, **kw):
    """csv.writer whose cells go through csv_safe. Use it for every table written from log content."""
    return _SafeWriter(fh, **kw)


# Classes of injected SQL text, first match wins. The names are written for a customer to read.
SQL_CLASSES = [
    ('destroy data',                  r"\bdrop\s+(table|database|view|proc)|\btruncate\s+table|\bdelete\s+from\b"),
    ('run operating-system commands', r"xp_cmdshell|sp_oacreate|sp_oamethod|xp_regread|xp_regwrite|sp_configure|clr\s+enabled|create\s+assembly\b|sys_exec|sys_eval|copy\s+\w+\s+from\s+program"),
    ('write to the database',         r"\bcreate\s+(table|proc|procedure|trigger|view|function|login|user)\b|\binsert\s+into\b|\bupdate\s+[\w\.\[\]]+\s+set\b|\balter\s+(table|login|user|database|role|server)\b|;\s*exec\b|\binto\s+(out|dump)file\b"),
    ('out-of-band channel',           r"xp_dirtree|xp_fileexist|xp_subdirs|openrowset|opendatasource|\\\\\\\\|bulk\s+insert|load_file|utl_http|utl_inaddr|dbms_ldap"),
    ('read credentials',              r"password|passwd|sql_logins|syslogins|pwdhash|securitystamp|loginname|credential|pg_shadow|mysql\.user"),
    ('time-delay test',               r"waitfor\s+delay|\bsleep\s*\(|pg_sleep|benchmark\s*\(|dbms_pipe|dbms_lock"),
    ('map the server and database',   r"@@version|@@servername|information_schema|\bsys\.|sysobjects|syscolumns|sysdatabases|db_name\s*\(|\bis_srvrolemember|\bis_member\b|has_perms_by_name|has_dbaccess|system_user|suser_s?name|user_name\s*\(|current_user|version\s*\(|pg_catalog|all_tables"),
    ('read through an error message', r"convert\s*\(\s*int|cast\s*\(.{0,160}as\s+(int|numeric)|\b1\s*/\s*0\b|extractvalue|updatexml"),
    ('union read',                    r"union(\s+all)?\s+select|union\s*/\*"),
    ('read data',                     r"\bselect\b.{0,200}\bfrom\b|\(\s*select\b"),
    ('true-or-false test',            r"(?:\band\b|\bor\b|\|\||&&)\s*\(?\s*'?[\w]{1,12}'?\s*(?:=|<|>|like|<>|!=)\s*'?[\w]{1,12}|\bcase\s+when\b|\biif\s*\(|\bhaving\b|\border\s+by\s+\d+|\bascii\s*\(|\bsubstring\s*\(|\blen\s*\(|\bchar\s*\("),
]
_sqlc = [(n, re.compile(p, re.I | re.S)) for n, p in SQL_CLASSES]


def sql_class(text):
    """Return a plain-words class for injected SQL text. Decode the text first (URL, hex, Unicode escapes)."""
    t = text or ''
    for name, rx in _sqlc:
        if rx.search(t):
            return name
    return 'quote and syntax probe' if re.search(r"['\";]|--|/\*|%27|%22", t) else 'other test value'


if __name__ == '__main__':
    tests = [
        (mask('user jane.doe@example.com called 5550123456 twice'), 'user <e-mail> called <10 digits> twice'),
        (mask_payload("id=1&password=Hunter2!&x=1"), 'id=1&password=<value withheld>&x=1'),
        (mask_payload("' or username='admin'--"), "' or username='<value>'--"),
        (mask_payload('q=0x4142434445464748494a4b4c4d4e4f50'), 'q=<hex, 34 characters>'),
        (shape('AB-2026-000123 jane'), 'AA-9{4}-9{6} a{4}'),
        (sql_class("1; exec xp_cmdshell 'whoami'"), 'run operating-system commands'),
        (sql_class("1' waitfor delay '0:0:5'--"), 'time-delay test'),
        (sql_class("1 union select name from sys.tables"), 'map the server and database'),
        (sql_class("1' and 1=1--"), 'true-or-false test'),
        (sql_class("O'Brien"), 'quote and syntax probe'),
        (sql_class('branch 12'), 'other test value'),
        (mask_payload('access_token=abc123def&x=1'), 'access_token=<value withheld>&x=1'),
        (mask_payload('ctl00$Main$txtPassword=Hunter2&btn=Login'), 'ctl00$Main$txtPassword=<value withheld>&btn=Login'),
        (mask_payload('{"user": "jdoe", "password": "Hunter 2"}'), '{"user": "jdoe", "password": "<value withheld>"}'),
        (mask_payload('shipping=express&pin=1234'), 'shipping=express&pin=<value withheld>'),
        (mask_url('Authorization: Bearer abcdefghijklmnop'), 'Authorization: Bearer <value withheld>'),
        (mask_url('/app/home;jsessionid=A1B2C3D4E5'), '/app/home;jsessionid=<value withheld>'),
        (mask_url('/api/v1/customers/profile/update'), '/api/v1/customers/profile/update'),
        (mask_url('Cookie: ASP.NET_SessionId=abc; .ASPXAUTH=def'), 'Cookie: ASP.NET_SessionId=<value withheld>; .ASPXAUTH=<value withheld>'),
        (mask_url('author=jdoe&bypass=1'), 'author=<value withheld>&bypass=1'),
        (mask_url('Authorization=Basic+dXNlcjpwYXNzd29yZA=='), 'Authorization=Basic+<value withheld>'),
        (mask_url('token=Bearer%20abcdefgh12'), 'token=Bearer%20<value withheld>'),
        (mask_payload('password=Digest-2024!&x=1'), 'password=<value withheld>&x=1'),
        (mask_url('token=Bearer%20abcdefgh%2Fsecret'), 'token=Bearer%20<value withheld>'),
        (mask_url('password=Basic+Training!2024&b=2'), 'password=<value withheld>&b=2'),
        (mask_url('Proxy-Authorization: Basic dXNlcjpw%2B%3D!x'), 'Proxy-Authorization: Basic <value withheld>'),
        (mask_payload('sent Bearer abcdefgh%2Fsecret!x ok'), 'sent Bearer <value withheld> ok'),
        (mask_payload("password=Basic+Dog's2024!&x=1"), 'password=<value withheld>&x=1'),
        (mask_url("password=Basic+Tra'ining2024&b=2"), 'password=<value withheld>&b=2'),
        (mask_url('Authorization: [Bearer abcdefgh123]'), 'Authorization: <value withheld>'),
        (mask_url('auth: type=Bearer abcdefgh123'), 'auth: <value withheld>'),
        (mask_url('Authorization: Bearer short'), 'Authorization: Bearer <value withheld>'),
        (mask_url('password=Basic+abc&b=2'), 'password=<value withheld>&b=2'),
        (mask_url("Authorization: Bearer abc'def\"ghi"), 'Authorization: Bearer <value withheld>'),
        (mask_payload("note Bearer abcd'efgh\"ij ok"), 'note Bearer <value withheld> ok'),
        (mask_payload('pass=ab,cd}x<y\'z&z=1'), 'pass=<value withheld>&z=1'),
        (mask_payload('{"password": "a\\"b,c}<d", "x": 1}'), '{"password": "<value withheld>", "x": 1}'),
        (mask_payload('{"pin":1234}'), '{"pin":<value withheld>}'),
        (mask_url('{"password":Bearer abcdefgh12 x}').count('abcdefgh'), 0),
        (mask_url('{"password":ab,cd}'), '{"password":<value withheld>}'),
        (mask_url('{"pin": true, "x": 1}'), '{"pin": <value withheld>, "x": 1}'),
        (mask_url('{"b":"{\\"password\\":\\"ab\\\\\\"cd ef, gh\\"}"}').count('ef'), 0),
        (mask_url('Authorization: Bearer Bearer abcdefgh123'), 'Authorization: Bearer Bearer <value withheld>'),
        (mask_url('token=Basic Bearer abcdefgh123'), 'token=Basic Bearer <value withheld>'),
        (mask_payload('saw Bearer Basic abcdefgh123 ok'), 'saw Bearer Basic <value withheld> ok'),
        (mask_url('password%3dBearer abc def'), 'password%3d<value withheld> def'),
        (mask_url('x=Authorization%3DBearer abcdefgh123'), 'x=Authorization%3DBearer <value withheld>'),
        (mask_url('q=%3DBearer abcdefgh123'), 'q=%3DBearer <value withheld>'),
        (any(w in mask_url('{"header":"Authorization: Bearer abc","password":"correct horse battery"}')
             for w in ('abc', 'correct', 'horse', 'battery')), False),
        (mask_payload('{"password": "Basic Training2024 secret words"}'), '{"password": "<value withheld>"}'),
        (mask_url('password: "Bearer x & y; z" next'), 'password: "<value withheld>" next'),
        (mask_url("pwd='two words' x=1"), "pwd='<value withheld>' x=1"),
        (mask_url('Authorization: "Bearer abc def"'), 'Authorization: "<value withheld>"'),
        (mask_payload('{"a":"x","pin":1234,"password":"secret pass"}'), '{"a":"x","pin":<value withheld>,"password":"<value withheld>"}'),
        (mask_payload('{"body":"{\\"password\\":\\"x y\\"}"}'), '{"body":"{\\"password\\":\\"<value withheld>\\"}"}'),
        (mask_url('{"h":"Authorization: Bearer abcdefgh12345678"}').count('abcdefgh'), 0),
        (csv_safe('=HYPERLINK("http://x")'), '\'=HYPERLINK("http://x")'),
        (csv_safe('-240'), '-240'),
        (csv_safe('-'), '-'),
        (csv_safe('+04:00'), "'+04:00"),
        (csv_safe('-2+3'), "'-2+3"),
        (csv_safe('@SUM(A1)'), "'@SUM(A1)"),
        (csv_safe(42), 42),
    ]
    # A marker secret in many field forms, quotings and neighbours, valid and malformed JSON: it must never survive.
    import random
    rnd, S, leaks = random.Random(7), 'SEKRITzz9', 0
    names = ['password', 'pwd', 'ctl00$Main$txtPassword', 'access_token', 'Authorization', 'pin', 'session', 'x-auth']
    fronts = ['', 'Bearer ', 'Basic+', 'Bearer%20', 'Digest-', '[Bearer ', 'type=Bearer ', 'Bearer Bearer ', 'Basic Bearer+']
    marks = ['', ',', '}', "'", '"', '<', '%2F', '!', ']', ':', '\\"', '+']
    after = ['', '&x=1', ';y=2', ' z', ',"note":"hello world"', '","password":"QQQ RRR"', ',password=QQQ', '"}']
    for _ in range(3000):
        name, front, nb = rnd.choice(names), rnd.choice(fronts), rnd.choice(after)
        val = front + 'AB' + rnd.choice(marks) + S + rnd.choice(marks) + 'CD'
        esc = rnd.choice([lambda v: v.replace('\\', '\\\\').replace('"', '\\"'), lambda v: v.replace('"', '\\"')])
        twice = val.replace('\\', '\\\\').replace('"', '\\"').replace('\\', '\\\\').replace('"', '\\"')
        for f in (name + rnd.choice(['=', ': ', ':', '%3D']) + val + nb, '{"%s":"%s"%s}' % (name, esc(val), nb),
                  '{"%s":%s%s}' % (name, val, nb), '{"b":"{\\"%s\\":\\"%s w, x\\"}"}' % (name, twice),
                  '{"%s": "%s two words"%s}' % (name, esc(val), nb), "%s='%s w'%s" % (name, val.replace("'", "\\'"), nb),
                  '{"h":"Authorization: Bearer abc","%s":"%s words"}' % (name, esc(val)),
                  'q=%3D' + front + 'ABCDEFGH' + S if front.strip()[-1:] in ('r', 'c', '+', '0') else ''):
            for fn in (mask_url, mask_payload):
                out = fn(f, 10000)
                leaks += S in out or 'QQQ' in out or 'RRR' in out
    tests.append(('fuzz leaks: %d' % leaks, 'fuzz leaks: 0'))
    bad = 0
    for got, want in tests:
        ok = got == want
        bad += not ok
        print('ok  ' if ok else 'FAIL', repr(got), '' if ok else '!= ' + repr(want))
    print('self-test:', 'passed' if not bad else '%d failed' % bad)
    raise SystemExit(1 if bad else 0)
