#!/usr/bin/env python3
"""Build the files that go on a release, in dist/. Standard library only.

Usage: python3 -I tools/build_release.py

For the version in the indicator file it writes:
  dist/ioc-hunt.skill                                    one file per skill, for upload to claude.ai
  dist/dfir-investigation.skill
  dist/dfir-report-writing.skill
  dist/outpace-indicators-<version>.zip    the indicators folder, for people who want only the data
  dist/SHA256SUMS

A .skill file is a zip of the skill folder with the folder name on top. Left out, as the official skill packager leaves
them out: the evals folder at the top of a skill, __pycache__, *.pyc and .DS_Store.
It refuses to build while a generated file is out of date. Run tools/check_release.py first: this script does not.
"""
import sys
sys.dont_write_bytecode = True
import os, zipfile, hashlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import build_feed                                           # noqa: E402

DIST = os.path.join(ROOT, 'dist')


def members(folder, skill):
    """Sorted (path on disk, name in the archive) for a folder, with the folder's own name on top."""
    top = os.path.basename(folder)
    out = []
    for root, dirs, files in os.walk(folder):
        rel = os.path.relpath(root, folder)
        dirs[:] = sorted(d for d in dirs if d not in ('__pycache__', 'node_modules') and not (skill and rel == '.' and d == 'evals'))
        for f in sorted(files):
            if f != '.DS_Store' and not f.endswith('.pyc'):
                out.append((os.path.join(root, f), '/'.join([top] + ([] if rel == '.' else rel.split(os.sep)) + [f])))
    return out


def pack(path, pairs, date):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for src, name in pairs:
            info = zipfile.ZipInfo(name, date + (0, 0, 0))      # a fixed time, so the file does not change between builds
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(src, 'rb') as fh:
                z.writestr(info, fh.read())
    return len(pairs)


def main(argv):
    if argv:
        print(__doc__)
        return 2
    feed, inds = build_feed.ioc_scan.load_feed(build_feed.MASTER)
    stale = build_feed.differences(build_feed.outputs(feed, inds))
    if stale:
        print('%d generated files are out of date. Run tools/build_feed.py, then tools/check_release.py.' % len(stale))
        return 1
    date = tuple(int(x) for x in feed['updated'].split('-'))
    shutil.rmtree(DIST, ignore_errors=True)
    os.makedirs(DIST)
    made = []
    base = os.path.join(ROOT, 'skills')
    for name in sorted(os.listdir(base)):
        if os.path.isfile(os.path.join(base, name, 'SKILL.md')):
            n = pack(os.path.join(DIST, name + '.skill'), members(os.path.join(base, name), True), date)
            made.append((name + '.skill', n))
    data = '%s-indicators-%s.zip' % (feed['name'], feed['version'])
    made.append((data, pack(os.path.join(DIST, data), members(build_feed.OUT, False), date)))
    with open(os.path.join(DIST, 'SHA256SUMS'), 'w', encoding='utf-8') as out:
        for name, n in made:
            with open(os.path.join(DIST, name), 'rb') as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
            out.write('%s  %s\n' % (digest, name))
            print('%-52s %3d files  %8d bytes' % (name, n, os.path.getsize(os.path.join(DIST, name))))
    print('written to dist/ with SHA256SUMS, for version %s' % feed['version'])
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
