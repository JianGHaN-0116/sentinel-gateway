"""
Sentinel Gateway — Feature Library Importer
Handles parsing, validation, versioning, and database import of
OpenAppFilter feature library files into PostgreSQL.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_pg_async_session
from app.models import AppFeatureSource, AppFeatureVersion, AppSignature
from app.services.feature_parser import FeatureLibraryParser, compute_file_hash
from app.schemas import FeatureUploadResponse


class FeatureLibraryImporter:
    """Orchestrates the full import pipeline:
    parse → validate → version → normalize → insert → compile notification
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        self.parser = FeatureLibraryParser()
        self.file_hash: str = ""
        self.source_id: Optional[int] = None

    async def import_from_bytes(
        self,
        file_data: bytes,
        source_name: str = "应用识别特征库",
        auto_activate: bool = True,
    ) -> FeatureUploadResponse:
        """Full import pipeline from raw .bin file bytes."""

        # 1. Parse
        self.file_hash = compute_file_hash(file_data)
        self.parser.parse_bin_file(file_data)
        stats = self.parser.stats()

        # 2. Find or create source
        self.source_id = await self._ensure_source(source_name)

        # 3. Check for duplicate version
        existing = await self.db.execute(
            select(AppFeatureVersion).where(
                AppFeatureVersion.source_id == self.source_id,
                AppFeatureVersion.file_hash == self.file_hash,
            )
        )
        if existing.scalar_one_or_none():
            return FeatureUploadResponse(
                source_id=self.source_id,
                version=stats["version"],
                signature_count=stats["total_apps"],
                compiled_at=None,
                status="skipped — version already imported",
            )

        # 4. Create version record
        version_record = AppFeatureVersion(
            source_id=self.source_id,
            version=stats["version"],
            signature_count=len(self.parser.export_as_signatures()),
            file_hash=self.file_hash,
            is_active=False,
        )
        self.db.add(version_record)
        await self.db.flush()

        # 5. Deactivate old signatures for this source
        await self.db.execute(
            update(AppSignature)
            .where(AppSignature.source_id == self.source_id)
            .values(enabled=False)
        )

        # 6. Insert new signatures in batches
        signatures = self.parser.export_as_signatures()
        batch_size = 500
        for i in range(0, len(signatures), batch_size):
            batch = signatures[i : i + batch_size]
            for sig_data in batch:
                sig = AppSignature(
                    app_id=sig_data["app_id"],
                    app_name=sig_data["app_name"],
                    category=sig_data["category"],
                    sub_category=sig_data.get("sub_category", ""),
                    matcher_type=sig_data["matcher_type"],
                    matcher_value=sig_data["matcher_value"],
                    matcher_meta=sig_data.get("matcher_meta", {}),
                    risk_level=sig_data["risk_level"],
                    feature_version=stats["version"],
                    source_id=self.source_id,
                    enabled=True,
                )
                self.db.add(sig)

        await self.db.flush()

        # 7. Activate version
        if auto_activate:
            # Deactivate all other versions
            await self.db.execute(
                update(AppFeatureVersion)
                .where(AppFeatureVersion.source_id == self.source_id)
                .values(is_active=False)
            )
            version_record.is_active = True
            version_record.compiled_at = datetime.now(timezone.utc)

        # 8. Update source last_updated
        await self.db.execute(
            update(AppFeatureSource)
            .where(AppFeatureSource.id == self.source_id)
            .values(last_updated_at=datetime.now(timezone.utc))
        )

        await self.db.commit()

        return FeatureUploadResponse(
            source_id=self.source_id,
            version=stats["version"],
            signature_count=len(signatures),
            compiled_at=version_record.compiled_at if auto_activate else None,
            status="imported and activated" if auto_activate else "imported (pending activation)",
        )

    async def _ensure_source(self, name: str) -> int:
        """Find or create the app feature source record."""
        result = await self.db.execute(
            select(AppFeatureSource).where(AppFeatureSource.name == name)
        )
        source = result.scalar_one_or_none()

        if source:
            return source.id

        source = AppFeatureSource(
            name=name,
            source_type="manual_upload",
            update_interval="manual",
            auto_update=False,
        )
        self.db.add(source)
        await self.db.flush()
        return source.id

    # ─── Static helper for direct parsing (used by CLI / testing) ─────

    @staticmethod
    def parse_file(file_path: str) -> FeatureLibraryParser:
        """Parse a .bin file from disk and return the parser."""
        parser = FeatureLibraryParser()
        with open(file_path, "rb") as f:
            parser.parse_bin_file(f.read())
        return parser

    @staticmethod
    def get_version_from_file(file_path: str) -> str:
        """Quickly extract the version string without full parsing."""
        import gzip, tarfile

        with open(file_path, "rb") as f:
            with gzip.GzipFile(fileobj=f) as gz:
                with tarfile.open(fileobj=gz, mode="r|") as tar:
                    for member in tar:
                        if "feature.cfg" in member.name:
                            cfg_data = tar.extractfile(member)
                            if cfg_data:
                                for line in cfg_data.read().decode("utf-8", errors="replace").split("\n")[:5]:
                                    if line.startswith("#version"):
                                        return line.split(maxsplit=1)[1].strip()
        return "unknown"
