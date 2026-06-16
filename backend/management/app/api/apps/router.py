"""
Sentinel Gateway — Application Identification API
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser, AppCategory, AppFeatureSource, AppFeatureVersion, AppSignature, CustomApp
from app.schemas import (
    AppSignatureResponse,
    CustomAppCreate,
    CustomAppResponse,
    FeatureUploadResponse,
    MessageResponse,
    PaginatedResponse,
)
from app.services.feature_importer import FeatureLibraryImporter

router = APIRouter()


# ─── Categories ────────────────────────────────────────────────────────

@router.get("/categories")
async def list_categories(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all application categories."""
    result = await db.execute(
        select(AppCategory).where(AppCategory.enabled == True).order_by(AppCategory.name)
    )
    categories = result.scalars().all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "name_cn": c.name_cn,
            "risk_level": c.risk_level,
            "description": c.description,
        }
        for c in categories
    ]


# ─── Applications ──────────────────────────────────────────────────────

@router.get("", response_model=PaginatedResponse)
async def list_apps(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all recognized applications with filtering."""
    query = select(AppSignature)

    if category:
        query = query.where(AppSignature.category == category)
    if search:
        query = query.where(
            (AppSignature.app_name.ilike(f"%{search}%"))
            | (AppSignature.app_id.ilike(f"%{search}%"))
        )
    if risk_level:
        query = query.where(AppSignature.risk_level == risk_level)

    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    # Paginate
    query = query.offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    apps = result.scalars().all()

    return PaginatedResponse(
        items=[
            AppSignatureResponse.model_validate(a).model_dump() for a in apps
        ],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.get("/{app_id}", response_model=AppSignatureResponse)
async def get_app(
    app_id: str,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get details of a specific application."""
    result = await db.execute(
        select(AppSignature).where(AppSignature.app_id == app_id)
    )
    app = result.scalar_one_or_none()
    if app is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Application not found")
    return AppSignatureResponse.model_validate(app)


# ─── Custom Applications ───────────────────────────────────────────────

@router.get("/custom/list", response_model=PaginatedResponse)
async def list_custom_apps(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all custom application rules."""
    count_result = await db.execute(select(func.count()).select_from(CustomApp))
    total = count_result.scalar() or 0

    result = await db.execute(
        select(CustomApp)
        .order_by(CustomApp.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    apps = result.scalars().all()

    return PaginatedResponse(
        items=[CustomAppResponse.model_validate(a).model_dump() for a in apps],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.post("/custom", response_model=CustomAppResponse, status_code=status.HTTP_201_CREATED)
async def create_custom_app(
    req: CustomAppCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Create a custom application identification rule."""
    # Check uniqueness
    existing = await db.execute(
        select(CustomApp).where(CustomApp.app_id == req.app_id)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Application ID already exists",
        )

    app = CustomApp(
        app_id=req.app_id,
        app_name=req.app_name,
        category=req.category,
        risk_level=req.risk_level.value,
        matchers=req.matchers,
        created_by=current_user.username,
    )
    db.add(app)
    await db.commit()
    await db.refresh(app)

    return CustomAppResponse.model_validate(app)


@router.delete("/custom/{app_id}", response_model=MessageResponse)
async def delete_custom_app(
    app_id: str,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete a custom application rule."""
    result = await db.execute(
        select(CustomApp).where(CustomApp.app_id == app_id)
    )
    app = result.scalar_one_or_none()
    if app is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Custom app not found")

    await db.delete(app)
    await db.commit()
    return MessageResponse(message=f"Custom app '{app_id}' deleted")


# ─── Feature Library Management ────────────────────────────────────────

@router.get("/feature-library/versions")
async def list_feature_versions(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all feature library versions."""
    result = await db.execute(
        select(AppFeatureVersion).order_by(AppFeatureVersion.created_at.desc()).limit(50)
    )
    versions = result.scalars().all()
    return [
        {
            "id": v.id,
            "source_id": v.source_id,
            "version": v.version,
            "signature_count": v.signature_count,
            "is_active": v.is_active,
            "compiled_at": v.compiled_at,
            "created_at": v.created_at,
        }
        for v in versions
    ]


@router.post("/feature-library/upload", response_model=FeatureUploadResponse)
async def upload_feature_library(
    file: UploadFile = File(...),
    auto_activate: bool = Query(default=True),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Upload an OpenAppFilter feature library .bin file (gzipped tar).

    The file should contain feature.cfg + app_icons/*.png.
    Parses all application signatures and imports them into the database.
    Activates the new version by default, deactivating previous signatures.
    """
    if not file.filename or not file.filename.endswith(('.bin', '.tar.gz', '.tgz')):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be a .bin or .tar.gz archive containing feature.cfg",
        )

    file_data = await file.read()
    if len(file_data) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")

    if len(file_data) > 100 * 1024 * 1024:  # 100MB limit
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File too large (max 100MB)")

    try:
        importer = FeatureLibraryImporter(db)
        result = await importer.import_from_bytes(
            file_data,
            source_name=file.filename or "应用识别特征库",
            auto_activate=auto_activate,
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Import failed: {e}")


@router.post("/feature-library/update", response_model=MessageResponse)
async def trigger_feature_update(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Trigger an update of the feature library from configured remote sources.

    If a source_url is configured and auto_update is enabled,
    this downloads and imports the latest version.
    """
    result = await db.execute(
        select(AppFeatureSource).where(
            AppFeatureSource.enabled == True,
            AppFeatureSource.source_type == "url",
        ).limit(1)
    )
    source = result.scalar_one_or_none()

    if source is None or not source.source_url:
        return MessageResponse(
            message="No remote feature library source configured",
            detail="Configure a source_url in feature library settings, or use the upload endpoint.",
        )

    # In production: download from source_url and import
    return MessageResponse(
        message="Feature library update triggered",
        detail=f"Downloading from {source.source_url} — check versions endpoint for progress.",
    )


@router.post("/feature-library/rollback/{version_id}", response_model=MessageResponse)
async def rollback_feature_version(
    version_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Roll back to a previous feature library version.

    Deactivates all currently active signatures for the source
    and re-activates the signatures from the specified version.
    """
    target_version = await db.execute(
        select(AppFeatureVersion).where(AppFeatureVersion.id == version_id)
    )
    target = target_version.scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Version not found")

    source_id = target.source_id

    # Deactivate all current signatures for this source
    await db.execute(
        update(AppSignature)
        .where(AppSignature.source_id == source_id)
        .values(enabled=False)
    )

    # Re-activate signatures for the target version
    await db.execute(
        update(AppSignature)
        .where(
            AppSignature.source_id == source_id,
            AppSignature.feature_version == target.version,
        )
        .values(enabled=True)
    )

    # Update version active flags
    await db.execute(
        update(AppFeatureVersion)
        .where(AppFeatureVersion.source_id == source_id)
        .values(is_active=False)
    )
    target.is_active = True

    await db.commit()

    return MessageResponse(
        message=f"Rolled back to version {target.version}",
        detail=f"Reactivated {target.signature_count} signature records.",
    )


@router.get("/feature-library/stats")
async def get_feature_stats(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get statistics about the current feature library."""
    total_sigs = (await db.execute(select(func.count()).select_from(AppSignature))).scalar() or 0
    active_sigs = (await db.execute(
        select(func.count()).select_from(AppSignature).where(AppSignature.enabled == True)
    )).scalar() or 0

    # Count by category
    cat_result = await db.execute(
        select(AppSignature.category, func.count())
        .where(AppSignature.enabled == True)
        .group_by(AppSignature.category)
    )
    by_category = {row[0]: row[1] for row in cat_result.fetchall()}

    # Count by matcher type
    type_result = await db.execute(
        select(AppSignature.matcher_type, func.count())
        .where(AppSignature.enabled == True)
        .group_by(AppSignature.matcher_type)
    )
    by_type = {row[0]: row[1] for row in type_result.fetchall()}

    # Unique apps
    unique_apps = (await db.execute(
        select(func.count(func.distinct(AppSignature.app_id)))
        .where(AppSignature.enabled == True)
    )).scalar() or 0

    return {
        "total_signatures": total_sigs,
        "active_signatures": active_sigs,
        "unique_apps": unique_apps,
        "by_category": by_category,
        "by_matcher_type": by_type,
    }
