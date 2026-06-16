#!/usr/bin/env python3
"""
Sentinel Gateway — Feature Library CLI Import Tool

Usage:
    python -m app.services.import_cli <path_to_bin_file> [--no-activate]

Imports an OpenAppFilter .bin file into the database.
Can be used without the web UI for initial setup or bulk imports.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_pg_async_session
from app.services.feature_importer import FeatureLibraryImporter
from app.services.feature_parser import FeatureLibraryParser


async def import_file(file_path: str, activate: bool = True):
    """Import a feature library .bin file into the database."""
    path = Path(file_path)
    if not path.exists():
        print(f"ERROR: File not found: {file_path}")
        sys.exit(1)

    print(f"Reading: {path.name} ({path.stat().st_size / 1024 / 1024:.1f} MB)")

    # Quick pre-parse to get stats
    parser = FeatureLibraryParser()
    with open(path, "rb") as f:
        file_data = f.read()
    parser.parse_bin_file(file_data)
    stats = parser.stats()

    print(f"  Version:    {stats['version']}")
    print(f"  Format:     {stats['format_version']}")
    print(f"  Apps:       {stats['total_apps']}")
    print(f"  Rules:      {stats['total_rules']}")
    print(f"  Signatures: {len(parser.export_as_signatures())}")
    print(f"  Icons:      {stats['icons_count']}")
    print()
    print("  By class:")
    for cid, cinfo in sorted(stats["classes"].items()):
        print(f"    Class {cid} ({cinfo['name']}): {cinfo['app_count']} apps")
    print()

    # Ask for confirmation
    confirm = input(f"Import {stats['total_apps']} apps into database? [y/N]: ")
    if confirm.lower() != "y":
        print("Aborted.")
        return

    # Import
    print("Importing...")
    async for session in get_pg_async_session():
        async with session as db:
            importer = FeatureLibraryImporter(db)
            result = await importer.import_from_bytes(
                file_data,
                source_name=path.name,
                auto_activate=activate,
            )
            print(f"\n  Result: {result.status}")
            print(f"  Source:  {result.source_id}")
            print(f"  Version: {result.version}")
            print(f"  Count:   {result.signature_count}")
            if result.compiled_at:
                print(f"  Compiled: {result.compiled_at.isoformat()}")
            break


async def show_current_state():
    """Show current database feature library state."""
    async for session in get_pg_async_session():
        async with session as db:
            from sqlalchemy import func, select
            from app.models import AppFeatureSource, AppFeatureVersion, AppSignature

            # Active sources
            sources = (await db.execute(
                select(AppFeatureSource).order_by(AppFeatureSource.name)
            )).scalars().all()

            print("=== Feature Library Sources ===")
            for s in sources:
                print(f"  [{s.id}] {s.name} (type={s.source_type}, auto_update={s.auto_update})")

            # Active version
            versions = (await db.execute(
                select(AppFeatureVersion).order_by(AppFeatureVersion.created_at.desc()).limit(5)
            )).scalars().all()

            print("\n=== Recent Versions ===")
            for v in versions:
                active = " [ACTIVE]" if v.is_active else ""
                print(f"  [{v.id}] v{v.version} — {v.signature_count} sigs{active}")
                if v.compiled_at:
                    print(f"       compiled: {v.compiled_at.isoformat()}")

            # Signature counts
            total = (await db.execute(select(func.count()).select_from(AppSignature))).scalar() or 0
            active = (await db.execute(
                select(func.count()).select_from(AppSignature).where(AppSignature.enabled == True)
            )).scalar() or 0
            unique = (await db.execute(
                select(func.count(func.distinct(AppSignature.app_id)))
                .where(AppSignature.enabled == True)
            )).scalar() or 0

            print(f"\n=== Signature Stats ===")
            print(f"  Total:    {total}")
            print(f"  Active:   {active}")
            print(f"  Unique apps: {unique}")
            break


def main():
    parser = argparse.ArgumentParser(
        description="Sentinel Gateway — Feature Library Import CLI"
    )
    sub = parser.add_subparsers(dest="command")

    imp = sub.add_parser("import", help="Import a .bin feature library file")
    imp.add_argument("file", help="Path to the .bin file")
    imp.add_argument("--no-activate", action="store_true", help="Import without activating")

    sub.add_parser("status", help="Show current feature library state")

    args = parser.parse_args()

    if args.command == "import":
        asyncio.run(import_file(args.file, activate=not args.no_activate))
    elif args.command == "status":
        asyncio.run(show_current_state())
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
