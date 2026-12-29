#!/usr/bin/env python3
"""Search logs for the indicators in this repository. A shortcut for skills/ioc-hunt/scripts/ioc_scan.py.

Usage: python3 hunt.py <file or folder> [...] [--where] [--out hits.csv] [--json]
       python3 hunt.py --make-sample <new folder>     write a made-up incident to try it on
       python3 hunt.py --list                         print the indicators

Python 3.9 or later. Nothing to install. See the scanner's own help for what it reads, what it counts and what a
result means:  python3 hunt.py --help
"""
import os, subprocess, sys

scanner = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'skills', 'ioc-hunt', 'scripts', 'ioc_scan.py')
sys.exit(subprocess.call([sys.executable, '-I', '-B', scanner] + sys.argv[1:]))
