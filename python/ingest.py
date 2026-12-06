#!/usr/bin/env python3
"""Chunk a repo by function with tree-sitter, embed locally, store in pgvector."""
import argparse
import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from fastembed import TextEmbedding
from tree_sitter_language_pack import get_parser

from common import MODEL, connect

LANGS = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
}
FUNC_TYPES = {
    "function_definition",
    "function_declaration",
    "generator_function_declaration",
    "method_definition",
    "method_declaration",
    "constructor_declaration",
    "function_item",
}
CLASS_TYPES = {"class_definition", "class_declaration", "impl_item", "trait_item", "interface_declaration"}
JS_DECLS = {"lexical_declaration", "variable_declaration"}
JS_FUNC_VALUES = {"arrow_function", "function_expression", "function"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", "target", "vendor"}
MAX_FILE_BYTES = 500_000
MAX_STORED_CHARS = 6000
MAX_EMBED_CHARS = 2000  # bge-small truncates at 512 tokens anyway
MODULE_FALLBACK_LINES = 80


@dataclass
class Chunk:
    symbol: str
    kind: str
    start_line: int
    end_line: int
    content: str


def _name(node, field="name") -> str | None:
    child = node.child_by_field_name(field)
    return child.text.decode() if child else None


def _chunk(node, symbol, kind, range_node=None) -> Chunk:
    r = range_node or node
    return Chunk(
        symbol=symbol,
        kind=kind,
        start_line=r.start_point[0] + 1,
        end_line=r.end_point[0] + 1,
        content=r.text.decode(errors="replace")[:MAX_STORED_CHARS],
    )


def chunk_source(src: bytes, lang: str, filename: str) -> list[Chunk]:
    tree = get_parser(lang).parse(src)
    out: list[Chunk] = []

    def qualify(scope, name):
        return ".".join([*scope, name])

    def walk(node, scope):
        t = node.type
        if t == "decorated_definition":
            inner = node.child_by_field_name("definition")
            if inner is not None and inner.type in FUNC_TYPES:
                out.append(_chunk(inner, qualify(scope, _name(inner) or "?"), "function", range_node=node))
                return
            if inner is not None:
                walk(inner, scope)
            return
        if t in FUNC_TYPES:
            kind = "method" if scope else "function"
            out.append(_chunk(node, qualify(scope, _name(node) or "?"), kind))
            return
        if t in JS_DECLS:
            for decl in node.named_children:
                value = decl.child_by_field_name("value")
                if decl.type == "variable_declarator" and value is not None and value.type in JS_FUNC_VALUES:
                    out.append(_chunk(decl, qualify(scope, _name(decl) or "?"), "function", range_node=node))
                    return
            return
        if t in CLASS_TYPES:
            # rust impl blocks name their target via the "type" field
            name = _name(node) or _name(node, "type") or "?"
            for child in node.children:
                walk(child, [*scope, name])
            return
        for child in node.children:
            walk(child, scope)

    walk(tree.root_node, [])

    if not out:
        head = b"\n".join(src.splitlines()[:MODULE_FALLBACK_LINES]).decode(errors="replace")
        if head.strip():
            n = min(len(src.splitlines()), MODULE_FALLBACK_LINES)
            out.append(Chunk(filename, "module", 1, max(n, 1), head[:MAX_STORED_CHARS]))
    return out


def list_files(repo: Path):
    try:
        res = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True
        )
        for rel in res.stdout.decode().split("\0"):
            if rel:
                yield rel
        return
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            yield str((Path(root) / f).relative_to(repo))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("repo", type=Path, nargs="?", default=Path("."), help="repo folder (default: .)")
    ap.add_argument("--name", help="label stored in the DB (default: folder name)")
    args = ap.parse_args()

    repo = args.repo.resolve()
    name = args.name or repo.name
    model = TextEmbedding(MODEL)

    with connect() as conn:
        known = dict(conn.execute("SELECT path, sha256 FROM files WHERE repo = %s", (name,)).fetchall())
        seen, indexed, skipped, n_chunks = set(), 0, 0, 0

        for rel in list_files(repo):
            lang = LANGS.get(Path(rel).suffix)
            full = repo / rel
            if lang is None or not full.is_file() or full.stat().st_size > MAX_FILE_BYTES:
                continue
            seen.add(rel)
            src = full.read_bytes()
            digest = hashlib.sha256(src).hexdigest()
            if known.get(rel) == digest:
                skipped += 1
                continue

            chunks = chunk_source(src, lang, Path(rel).name)
            texts = [f"{rel} :: {c.symbol}\n{c.content[:MAX_EMBED_CHARS]}" for c in chunks]
            vectors = list(model.embed(texts, batch_size=32)) if texts else []

            conn.execute("DELETE FROM chunks WHERE repo = %s AND path = %s", (name, rel))
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO chunks (repo, path, symbol, kind, lang, start_line, end_line, content, embedding)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    [
                        (name, rel, c.symbol, c.kind, lang, c.start_line, c.end_line, c.content, v)
                        for c, v in zip(chunks, vectors)
                    ],
                )
            conn.execute(
                "INSERT INTO files (repo, path, sha256) VALUES (%s, %s, %s)"
                " ON CONFLICT (repo, path) DO UPDATE SET sha256 = EXCLUDED.sha256",
                (name, rel, digest),
            )
            conn.commit()
            indexed += 1
            n_chunks += len(chunks)
            print(f"  {rel}: {len(chunks)} chunks")

        gone = set(known) - seen
        for rel in gone:
            conn.execute("DELETE FROM chunks WHERE repo = %s AND path = %s", (name, rel))
            conn.execute("DELETE FROM files WHERE repo = %s AND path = %s", (name, rel))
        conn.commit()

    print(f"{name}: indexed {indexed} files ({n_chunks} chunks), unchanged {skipped}, removed {len(gone)}")


if __name__ == "__main__":
    main()
