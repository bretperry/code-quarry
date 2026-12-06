"""code-scry entry point: `code-scry index|search ...`."""
import sys

import ingest
import search

COMMANDS = {"index": ingest.main, "search": search.main}


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print("usage: code-scry {index,search} [args]   (try: code-scry search --help)")
        raise SystemExit(2)
    cmd = sys.argv[1]
    sys.argv = [f"code-scry {cmd}", *sys.argv[2:]]
    COMMANDS[cmd]()
