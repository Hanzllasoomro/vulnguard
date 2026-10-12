import sys

# Windows consoles default to cp1252 and crash on non-ASCII output; force UTF-8.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

from .cli import app

app()

