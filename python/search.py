#!/usr/bin/env python3
"""Search indexed code with a plain-English query."""
import argparse
import subprocess
import sys
from pathlib import Path

from fastembed import TextEmbedding

from common import MODEL, QUERY_PREFIX, connect

SQL = """
SELECT repo, path, symbol, kind, start_line, end_line, content,
       1 - (embedding <=> %(q)s) AS score
FROM chunks
WHERE (%(repo)s::text IS NULL OR repo = %(repo)s)
ORDER BY embedding <=> %(q)s
LIMIT %(k)s
"""


def default_repo(conn) -> str | None:
    """Name of the repo containing the current directory, if it has been indexed."""
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        top = str(Path.cwd())
    name = Path(top).name
    found = conn.execute("SELECT 1 FROM files WHERE repo = %s LIMIT 1", (name,)).fetchone()
    return name if found else None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("query", nargs="+")
    ap.add_argument("--repo", help="indexed repo to search (default: the repo you're in)")
    ap.add_argument("--all", action="store_true", help="search every indexed repo")
    ap.add_argument("-k", type=int, default=5)
    ap.add_argument("--lines", type=int, default=6, help="snippet lines per hit")
    args = ap.parse_args()

    query = " ".join(args.query)
    q = next(iter(TextEmbedding(MODEL).embed([QUERY_PREFIX + query])))

    with connect() as conn:
        repo = None if args.all else (args.repo or default_repo(conn))
        print(f"(searching {repo or 'all repos'})", file=sys.stderr)
        rows = conn.execute(SQL, {"q": q, "repo": repo, "k": args.k}).fetchall()

    for repo, path, symbol, kind, start, end, content, score in rows:
        print(f"\n{score:.3f}  {repo}/{path}:{start}-{end}  {symbol} ({kind})")
        for line in content.splitlines()[: args.lines]:
            print(f"    {line}")


if __name__ == "__main__":
    main()
