from __future__ import annotations

import argparse
import json

from app.services.dbir_rag import DBIRIndexer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Index the Verizon DBIR 2025 PDF into local ChromaDB.")
    parser.add_argument("--dry-run", action="store_true", help="Estimate pages, chunks, tokens and cost without embedding.")
    parser.add_argument("--force", action="store_true", help="Reindex the source document even if it was already indexed.")
    parser.add_argument("--rebuild", action="store_true", help="Delete and recreate the Chroma collection before indexing.")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    summary = DBIRIndexer().index(dry_run=args.dry_run, force=args.force, rebuild=args.rebuild)
    print(json.dumps(summary.__dict__, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
