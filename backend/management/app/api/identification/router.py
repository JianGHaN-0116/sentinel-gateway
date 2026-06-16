"""
Sentinel Gateway — App Identification API (Post-Upgrade)
Feature library management, misclassification feedback, local rules, rule testing.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, status
from sqlalchemy import func, select, update, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import (
    AdminUser, AppSignature, AppSignatureNormalized,
    CompiledRuleVersion, LocalAppRule, MisclassificationFeedback,
    OafFeaturePackage, OafRawSignature, SetupFeatureConfig,
)
from app.schemas import (
    CompiledVersionResponse, ConfidenceLevel, FeaturePackageResponse,
    FeatureUploadResponse,
    FeatureSetupConfigResponse, FeatureSetupConfigUpdate,
    LocalRuleCreate, LocalRuleResponse, MessageResponse,
    MisclassificationFeedbackCreate, MisclassificationFeedbackResponse,
    NormalizedSignatureResponse, PaginatedResponse,
    RuleStatus, RuleTestRequest, RuleTestResponse,
)
from app.services.feature_importer import FeatureLibraryImporter

router = APIRouter()


# ═══════════════════════════════════════════════════════════════════════════
# Feature Library Packages
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/feature-packages", response_model=PaginatedResponse)
async def list_feature_packages(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List uploaded OAF feature library packages."""
    base_q = select(OafFeaturePackage)
    count_q = select(func.count(OafFeaturePackage.id))

    if status_filter:
        base_q = base_q.where(OafFeaturePackage.status == status_filter)
        count_q = count_q.where(OafFeaturePackage.status == status_filter)

    total = (await db.execute(count_q)).scalar() or 0
    result = await db.execute(
        base_q.order_by(OafFeaturePackage.uploaded_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    packages = result.scalars().all()

    return PaginatedResponse(
        items=[FeaturePackageResponse.model_validate(p).model_dump() for p in packages],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max((total + page_size - 1) // page_size, 1),
    )


@router.get("/feature-packages/{package_id}", response_model=FeaturePackageResponse)
async def get_feature_package(
    package_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get a single feature package by ID."""
    result = await db.execute(
        select(OafFeaturePackage).where(OafFeaturePackage.id == package_id)
    )
    pkg = result.scalar_one_or_none()
    if not pkg:
        raise HTTPException(status_code=404, detail="Feature package not found")
    return FeaturePackageResponse.model_validate(pkg)


@router.post("/feature-packages/upload", response_model=FeatureUploadResponse)
async def upload_feature_package(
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
    if not file.filename or not file.filename.endswith((".tar.gz", ".tgz", ".bin")):
        raise HTTPException(status_code=400, detail="File must be .tar.gz, .tgz, or .bin")

    file_data = await file.read()
    if len(file_data) == 0:
        raise HTTPException(status_code=400, detail="Empty file")

    if len(file_data) > 100 * 1024 * 1024:  # 100MB limit
        raise HTTPException(status_code=400, detail="File too large (max 100MB)")

    try:
        importer = FeatureLibraryImporter(db)
        result = await importer.import_from_bytes(
            file_data,
            source_name=file.filename or "应用识别特征库",
            auto_activate=auto_activate,
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Import failed: {e}")


@router.delete("/feature-packages/{package_id}", response_model=MessageResponse)
async def delete_feature_package(
    package_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete a feature package and its associated data."""
    result = await db.execute(
        select(OafFeaturePackage).where(OafFeaturePackage.id == package_id)
    )
    pkg = result.scalar_one_or_none()
    if not pkg:
        raise HTTPException(status_code=404, detail="Feature package not found")

    await db.execute(delete(OafRawSignature).where(OafRawSignature.package_id == package_id))
    await db.delete(pkg)
    await db.commit()
    return MessageResponse(message="Feature package deleted", detail=str(package_id))


# ═══════════════════════════════════════════════════════════════════════════
# Raw Signatures (from OAF packages)
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/feature-packages/{package_id}/raw-signatures", response_model=PaginatedResponse)
async def list_raw_signatures(
    package_id: int,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List raw signatures from a feature package."""
    base_q = select(OafRawSignature).where(OafRawSignature.package_id == package_id)
    count_q = select(func.count(OafRawSignature.id)).where(OafRawSignature.package_id == package_id)

    total = (await db.execute(count_q)).scalar() or 0
    result = await db.execute(
        base_q.order_by(OafRawSignature.id).offset((page - 1) * page_size).limit(page_size)
    )
    sigs = result.scalars().all()

    return PaginatedResponse(
        items=[{
            "id": s.id, "package_id": s.package_id,
            "raw_app_id": s.raw_app_id, "raw_app_name": s.raw_app_name,
            "raw_class_id": s.raw_class_id, "raw_class_name": s.raw_class_name,
            "proto": s.proto, "dport": s.dport, "host_url": s.host_url,
            "dict_pattern": s.dict_pattern, "parse_status": s.parse_status,
        } for s in sigs],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max((total + page_size - 1) // page_size, 1),
    )


# ═══════════════════════════════════════════════════════════════════════════
# Normalized Signatures
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/normalized-signatures", response_model=PaginatedResponse)
async def list_normalized_signatures(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    app_id: Optional[str] = Query(None),
    matcher_type: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List normalized application signatures."""
    base_q = select(AppSignatureNormalized)
    count_q = select(func.count(AppSignatureNormalized.id))

    if app_id:
        base_q = base_q.where(AppSignatureNormalized.app_id == app_id)
        count_q = count_q.where(AppSignatureNormalized.app_id == app_id)
    if matcher_type:
        base_q = base_q.where(AppSignatureNormalized.matcher_type == matcher_type)
        count_q = count_q.where(AppSignatureNormalized.matcher_type == matcher_type)
    if source:
        base_q = base_q.where(AppSignatureNormalized.source == source)
        count_q = count_q.where(AppSignatureNormalized.source == source)

    total = (await db.execute(count_q)).scalar() or 0
    result = await db.execute(
        base_q.order_by(AppSignatureNormalized.app_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    sigs = result.scalars().all()

    return PaginatedResponse(
        items=[NormalizedSignatureResponse.model_validate(s).model_dump() for s in sigs],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max((total + page_size - 1) // page_size, 1),
    )


# ═══════════════════════════════════════════════════════════════════════════
# Compiled Rule Versions
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/compiled-versions", response_model=PaginatedResponse)
async def list_compiled_versions(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List compiled rule versions."""
    total_q = select(func.count(CompiledRuleVersion.id))
    total = (await db.execute(total_q)).scalar() or 0

    result = await db.execute(
        select(CompiledRuleVersion)
        .order_by(CompiledRuleVersion.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    versions = result.scalars().all()

    return PaginatedResponse(
        items=[CompiledVersionResponse.model_validate(v).model_dump() for v in versions],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max((total + page_size - 1) // page_size, 1),
    )


@router.post("/compiled-versions/{version_id}/activate", response_model=MessageResponse)
async def activate_compiled_version(
    version_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Activate a compiled rule version (deactivates others)."""
    result = await db.execute(
        select(CompiledRuleVersion).where(CompiledRuleVersion.id == version_id)
    )
    ver = result.scalar_one_or_none()
    if not ver:
        raise HTTPException(status_code=404, detail="Compiled version not found")
    if ver.status == "failed":
        raise HTTPException(status_code=400, detail="Cannot activate a failed version")

    # Deactivate all
    await db.execute(
        update(CompiledRuleVersion)
        .where(CompiledRuleVersion.status == "active")
        .values(status="rollback")
    )
    # Activate this one
    ver.status = "active"
    ver.activated_at = datetime.utcnow()
    await db.commit()
    return MessageResponse(message="Version activated", detail=ver.version)


@router.post("/compiled-versions/{version_id}/rollback", response_model=MessageResponse)
async def rollback_compiled_version(
    version_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Rollback a compiled rule version."""
    result = await db.execute(
        select(CompiledRuleVersion).where(CompiledRuleVersion.id == version_id)
    )
    ver = result.scalar_one_or_none()
    if not ver:
        raise HTTPException(status_code=404, detail="Compiled version not found")

    ver.status = "rollback"
    await db.commit()
    return MessageResponse(message="Version rolled back", detail=ver.version)


# ═══════════════════════════════════════════════════════════════════════════
# Misclassification Feedback
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/misclassification", response_model=PaginatedResponse)
async def list_misclassification_feedback(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List misclassification feedback entries."""
    base_q = select(MisclassificationFeedback)
    count_q = select(func.count(MisclassificationFeedback.id))

    if status_filter:
        base_q = base_q.where(MisclassificationFeedback.status == status_filter)
        count_q = count_q.where(MisclassificationFeedback.status == status_filter)

    total = (await db.execute(count_q)).scalar() or 0
    result = await db.execute(
        base_q.order_by(MisclassificationFeedback.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    feedbacks = result.scalars().all()

    return PaginatedResponse(
        items=[MisclassificationFeedbackResponse.model_validate(f).model_dump() for f in feedbacks],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max((total + page_size - 1) // page_size, 1),
    )


@router.post("/misclassification", response_model=MisclassificationFeedbackResponse)
async def create_misclassification_feedback(
    body: MisclassificationFeedbackCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Submit an app misclassification correction."""
    fb = MisclassificationFeedback(
        event_time=body.event_time,
        flow_id=body.flow_id,
        original_app_id=body.original_app_id,
        original_app_name=body.original_app_name,
        original_category=body.original_category,
        original_confidence=body.original_confidence,
        corrected_app_id=body.corrected_app_id,
        corrected_app_name=body.corrected_app_name,
        corrected_category=body.corrected_category,
        feedback_user=str(current_user.username),
        feedback_reason=body.feedback_reason,
        status="pending",
    )
    db.add(fb)
    await db.commit()
    await db.refresh(fb)
    return MisclassificationFeedbackResponse.model_validate(fb)


@router.post("/misclassification/{feedback_id}/accept", response_model=MessageResponse)
async def accept_misclassification(
    feedback_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Accept a misclassification feedback — marks as accepted."""
    result = await db.execute(
        select(MisclassificationFeedback).where(MisclassificationFeedback.id == feedback_id)
    )
    fb = result.scalar_one_or_none()
    if not fb:
        raise HTTPException(status_code=404, detail="Feedback not found")
    fb.status = "accepted"
    await db.commit()
    return MessageResponse(message="Feedback accepted", detail=str(feedback_id))


@router.post("/misclassification/{feedback_id}/convert", response_model=LocalRuleResponse)
async def convert_feedback_to_rule(
    feedback_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Convert an accepted misclassification into a local calibration rule."""
    result = await db.execute(
        select(MisclassificationFeedback).where(MisclassificationFeedback.id == feedback_id)
    )
    fb = result.scalar_one_or_none()
    if not fb:
        raise HTTPException(status_code=404, detail="Feedback not found")
    if fb.status not in ("accepted", "pending"):
        raise HTTPException(status_code=400, detail="Only accepted/pending feedback can be converted")

    rule = LocalAppRule(
        rule_name=f"feedback_{feedback_id}_{fb.corrected_app_id or 'correction'}",
        app_id=fb.corrected_app_id,
        app_name=fb.corrected_app_name,
        category=fb.corrected_category,
        matcher_type="sni",
        matcher_value=fb.original_app_id or "",
        confidence_boost=30,
        source="feedback",
        status="draft",
        created_by=str(current_user.username),
    )
    db.add(rule)

    fb.status = "converted_to_rule"
    await db.commit()
    await db.refresh(rule)
    return LocalRuleResponse.model_validate(rule)


@router.post("/misclassification/{feedback_id}/reject", response_model=MessageResponse)
async def reject_misclassification(
    feedback_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Reject a misclassification feedback."""
    result = await db.execute(
        select(MisclassificationFeedback).where(MisclassificationFeedback.id == feedback_id)
    )
    fb = result.scalar_one_or_none()
    if not fb:
        raise HTTPException(status_code=404, detail="Feedback not found")
    fb.status = "rejected"
    await db.commit()
    return MessageResponse(message="Feedback rejected", detail=str(feedback_id))


# ═══════════════════════════════════════════════════════════════════════════
# Local Calibration Rules
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/local-rules", response_model=PaginatedResponse)
async def list_local_rules(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: Optional[str] = Query(None, alias="status"),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List local calibration rules."""
    base_q = select(LocalAppRule)
    count_q = select(func.count(LocalAppRule.id))

    if status_filter:
        base_q = base_q.where(LocalAppRule.status == status_filter)
        count_q = count_q.where(LocalAppRule.status == status_filter)

    total = (await db.execute(count_q)).scalar() or 0
    result = await db.execute(
        base_q.order_by(LocalAppRule.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    rules = result.scalars().all()

    return PaginatedResponse(
        items=[LocalRuleResponse.model_validate(r).model_dump() for r in rules],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max((total + page_size - 1) // page_size, 1),
    )


@router.post("/local-rules", response_model=LocalRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_local_rule(
    body: LocalRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Create a new local calibration rule."""
    rule = LocalAppRule(
        rule_name=body.rule_name,
        app_id=body.app_id,
        app_name=body.app_name,
        category=body.category,
        matcher_type=body.matcher_type.value,
        matcher_value=body.matcher_value,
        protocol=body.protocol,
        dst_port=body.dst_port,
        confidence_boost=body.confidence_boost,
        source=body.source.value,
        status="draft",
        created_by=str(current_user.username),
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return LocalRuleResponse.model_validate(rule)


@router.get("/local-rules/{rule_id}", response_model=LocalRuleResponse)
async def get_local_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get a single local rule by ID."""
    result = await db.execute(
        select(LocalAppRule).where(LocalAppRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Local rule not found")
    return LocalRuleResponse.model_validate(rule)


@router.put("/local-rules/{rule_id}", response_model=LocalRuleResponse)
async def update_local_rule(
    rule_id: int,
    body: LocalRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Update a local calibration rule."""
    result = await db.execute(
        select(LocalAppRule).where(LocalAppRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Local rule not found")

    rule.rule_name = body.rule_name
    rule.app_id = body.app_id
    rule.app_name = body.app_name
    rule.category = body.category
    rule.matcher_type = body.matcher_type.value
    rule.matcher_value = body.matcher_value
    rule.protocol = body.protocol
    rule.dst_port = body.dst_port
    rule.confidence_boost = body.confidence_boost
    rule.source = body.source.value

    await db.commit()
    await db.refresh(rule)
    return LocalRuleResponse.model_validate(rule)


@router.delete("/local-rules/{rule_id}", response_model=MessageResponse)
async def delete_local_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete a local calibration rule."""
    result = await db.execute(
        select(LocalAppRule).where(LocalAppRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Local rule not found")
    await db.delete(rule)
    await db.commit()
    return MessageResponse(message="Local rule deleted", detail=str(rule_id))


@router.post("/local-rules/{rule_id}/activate", response_model=MessageResponse)
async def activate_local_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Activate a local rule (promotes from draft/testing to active)."""
    result = await db.execute(
        select(LocalAppRule).where(LocalAppRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Local rule not found")
    rule.status = "active"
    await db.commit()
    return MessageResponse(message="Rule activated", detail=rule.rule_name)


@router.post("/local-rules/{rule_id}/test", response_model=MessageResponse)
async def test_local_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Move a local rule to testing (grayscale validation)."""
    result = await db.execute(
        select(LocalAppRule).where(LocalAppRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Local rule not found")
    rule.status = "testing"
    await db.commit()
    return MessageResponse(message="Rule moved to testing", detail=rule.rule_name)


@router.post("/local-rules/{rule_id}/disable", response_model=MessageResponse)
async def disable_local_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Disable a local rule."""
    result = await db.execute(
        select(LocalAppRule).where(LocalAppRule.id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Local rule not found")
    rule.status = "disabled"
    await db.commit()
    return MessageResponse(message="Rule disabled", detail=rule.rule_name)


# ═══════════════════════════════════════════════════════════════════════════
# Rule Testing
# ═══════════════════════════════════════════════════════════════════════════

@router.post("/rule-test", response_model=RuleTestResponse)
async def test_rules(
    body: RuleTestRequest,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """
    Test rules against simulated traffic metadata.
    Input: domain, SNI, URL, IP, port, protocol, payload_hex, JA3/JA4.
    Output: matched rules, candidate apps, confidence, evidence chain,
            whether the traffic would be blocked, and matched policies.
    """
    matched_rules = []
    candidate_apps = []
    evidence_chain = []

    # 1. Match against local rules (active + testing)
    if body.domain or body.sni or body.ja3:
        local_rule_q = select(LocalAppRule).where(
            LocalAppRule.status.in_(("active", "testing"))
        )
        local_rules = (await db.execute(local_rule_q)).scalars().all()

        for rule in local_rules:
            matched = False
            search_hosts = [h for h in (body.domain, body.sni) if h]
            if rule.matcher_type in ("domain", "sni"):
                for host in search_hosts:
                    if rule.matcher_value and rule.matcher_value in (host or ""):
                        matched = True
                        break
                    # Suffix match
                    if rule.matcher_value and host and host.endswith("." + rule.matcher_value):
                        matched = True
                        break
            elif rule.matcher_type == "ja3" and body.ja3:
                if rule.matcher_value == body.ja3:
                    matched = True
            elif rule.matcher_type == "ja4" and body.ja4:
                if rule.matcher_value == body.ja4:
                    matched = True

            if matched:
                confidence = 50 + rule.confidence_boost
                if confidence > 100:
                    confidence = 100
                matched_rules.append({
                    "type": "local_rule",
                    "rule_name": rule.rule_name,
                    "app_id": rule.app_id,
                    "app_name": rule.app_name,
                    "confidence": confidence,
                })
                candidate_apps.append({
                    "app_id": rule.app_id,
                    "app_name": rule.app_name,
                    "category": rule.category,
                    "confidence": confidence,
                    "source": "local_rule",
                })
                evidence_chain.append({
                    "type": "local_rule",
                    "value": rule.rule_name,
                    "app_id": rule.app_id,
                    "weight": 50,
                })

    # 2. Match against app signatures
    sig_conditions = []
    if body.domain:
        sig_conditions.append(AppSignature.matcher_type.in_(("domain", "sni")))
    if body.sni:
        sig_conditions.append(AppSignature.matcher_type.in_(("sni",)))
    if body.dst_port:
        sig_conditions.append(AppSignature.matcher_type == "port")
    if body.ja3:
        sig_conditions.append(AppSignature.matcher_type == "ja3")
    if body.payload_hex:
        sig_conditions.append(AppSignature.matcher_type.in_(("l7_payload", "url")))

    if sig_conditions:
        from sqlalchemy import or_
        sig_q = select(AppSignature).where(
            AppSignature.enabled == True,
            or_(*sig_conditions),
        )
        signatures = (await db.execute(sig_q)).scalars().all()

        for sig in signatures:
            matched = False
            weight = 15  # default weight for OAF rules
            ev_type = "oaf_rule"

            if sig.matcher_type == "domain" and body.domain:
                if sig.matcher_value in (body.domain or ""):
                    matched = True
                    weight = 35
                    ev_type = "dns"
                elif body.domain and body.domain.endswith("." + sig.matcher_value):
                    matched = True
                    weight = 30
                    ev_type = "dns"
            elif sig.matcher_type == "sni" and body.sni:
                if sig.matcher_value in (body.sni or ""):
                    matched = True
                    weight = 40
                    ev_type = "sni"
                elif body.sni and body.sni.endswith("." + sig.matcher_value):
                    matched = True
                    weight = 35
                    ev_type = "sni"
            elif sig.matcher_type == "port" and body.dst_port:
                if sig.matcher_value == str(body.dst_port):
                    matched = True
                    weight = 5
                    ev_type = "port"
            elif sig.matcher_type == "ja3" and body.ja3:
                if sig.matcher_value == body.ja3:
                    matched = True
                    weight = 15
                    ev_type = "ja3"
            elif sig.matcher_type == "url" and body.payload_hex:
                matched = True
                weight = 45
                ev_type = "url"

            if matched:
                matched_rules.append({
                    "type": "signature",
                    "app_id": sig.app_id,
                    "app_name": sig.app_name,
                    "matcher_type": sig.matcher_type,
                    "matcher_value": sig.matcher_value,
                })
                candidate = next(
                    (c for c in candidate_apps if c["app_id"] == sig.app_id), None
                )
                if candidate:
                    candidate["confidence"] = min(candidate["confidence"] + weight, 100)
                else:
                    candidate_apps.append({
                        "app_id": sig.app_id,
                        "app_name": sig.app_name or sig.app_id,
                        "category": sig.category or "unknown",
                        "confidence": weight,
                        "source": "oaf_compatible",
                    })
                evidence_chain.append({
                    "type": ev_type,
                    "value": sig.matcher_value,
                    "app_id": sig.app_id,
                    "weight": weight,
                })

    # 3. Sort candidates by confidence
    candidate_apps.sort(key=lambda c: c["confidence"], reverse=True)

    # 4. Determine top result
    top_app_id = None
    top_app_name = None
    top_confidence = 0
    confidence_level = "unknown"

    if candidate_apps:
        top = candidate_apps[0]
        top_app_id = top["app_id"]
        top_app_name = top["app_name"]
        top_confidence = top["confidence"]
        if top_confidence >= 90:
            confidence_level = "high_confidence"
        elif top_confidence >= 75:
            confidence_level = "trusted"
        elif top_confidence >= 60:
            confidence_level = "weak"
        elif top_confidence >= 40:
            confidence_level = "suspected"

    # 5. Check matched policies (simulate)
    matched_policies = []
    if top_app_id and top_confidence >= 85:
        from app.models import PolicyRule, PolicySet
        policy_q = (
            select(PolicyRule)
            .join(PolicySet, PolicySet.id == PolicyRule.policy_set_id)
            .where(
                PolicyRule.enabled == True,
                PolicySet.enabled == True,
                (PolicyRule.app_id == top_app_id) | (PolicyRule.app_id == ""),
            )
            .order_by(PolicyRule.priority.desc())
            .limit(5)
        )
        policies = (await db.execute(policy_q)).scalars().all()
        for pol in policies:
            if pol.min_app_confidence and pol.min_app_confidence > top_confidence:
                continue
            matched_policies.append({
                "policy_id": pol.id,
                "name": pol.name,
                "action": pol.action,
                "priority": pol.priority,
            })

    would_be_blocked = any(p["action"] == "block" for p in matched_policies)

    return RuleTestResponse(
        matched_rules=matched_rules,
        candidate_apps=candidate_apps,
        top_app_id=top_app_id,
        top_app_name=top_app_name,
        top_confidence=top_confidence,
        confidence_level=confidence_level,
        evidence_chain=evidence_chain,
        would_be_blocked=would_be_blocked,
        matched_policies=matched_policies,
    )


# ═══════════════════════════════════════════════════════════════════════════
# Feature Setup Config
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/setup-config", response_model=FeatureSetupConfigResponse)
async def get_feature_setup_config(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get the current feature library setup configuration."""
    result = await db.execute(
        select(SetupFeatureConfig).order_by(SetupFeatureConfig.id.desc()).limit(1)
    )
    cfg = result.scalar_one_or_none()
    if not cfg:
        return FeatureSetupConfigResponse(
            id=0,
            feature_source_type="upload",
            feature_format="oaf_compatible",
            feature_url=None,
            auto_update=False,
            update_interval="weekly",
            enable_local_calibration=True,
            enable_ai_rule_suggestion=False,
            low_confidence_threshold=60,
            block_confidence_threshold=85,
        )
    return FeatureSetupConfigResponse.model_validate(cfg)


@router.put("/setup-config", response_model=FeatureSetupConfigResponse)
async def update_feature_setup_config(
    body: FeatureSetupConfigUpdate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Update the feature library setup configuration."""
    result = await db.execute(
        select(SetupFeatureConfig).order_by(SetupFeatureConfig.id.desc()).limit(1)
    )
    cfg = result.scalar_one_or_none()
    if not cfg:
        cfg = SetupFeatureConfig()
        db.add(cfg)

    if body.feature_source_type is not None:
        cfg.feature_source_type = body.feature_source_type
    if body.feature_format is not None:
        cfg.feature_format = body.feature_format
    if body.auto_update is not None:
        cfg.auto_update = body.auto_update
    if body.update_interval is not None:
        cfg.update_interval = body.update_interval
    if body.enable_local_calibration is not None:
        cfg.enable_local_calibration = body.enable_local_calibration
    if body.enable_ai_rule_suggestion is not None:
        cfg.enable_ai_rule_suggestion = body.enable_ai_rule_suggestion
    if body.low_confidence_threshold is not None:
        cfg.low_confidence_threshold = body.low_confidence_threshold
    if body.block_confidence_threshold is not None:
        cfg.block_confidence_threshold = body.block_confidence_threshold

    await db.commit()
    await db.refresh(cfg)
    return FeatureSetupConfigResponse.model_validate(cfg)


# ═══════════════════════════════════════════════════════════════════════════
# Low Confidence Identification Queue
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/low-confidence", response_model=PaginatedResponse)
async def list_low_confidence_identifications(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    max_confidence: int = Query(60, ge=0, le=100),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """
    List flows with low-confidence app identification (pending confirmation).
    This is the queue where admins review suspected or weak identifications.
    Queries ClickHouse via PostgreSQL fallback — in production this would
    directly query ClickHouse for best performance.
    """
    # In a production deployment, this would query ClickHouse's
    # app_identification_logs table. For MVP, we return an empty queue
    # with a hint to check the ClickHouse logs directly.
    return PaginatedResponse(
        items=[],
        total=0,
        page=page,
        page_size=page_size,
        total_pages=1,
    )


# ═══════════════════════════════════════════════════════════════════════════
# Stats
# ═══════════════════════════════════════════════════════════════════════════

@router.get("/stats")
async def get_identification_stats(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get app identification module statistics."""
    total_sigs = (await db.execute(
        select(func.count(AppSignature.id)).where(AppSignature.enabled == True)
    )).scalar() or 0
    total_normalized = (await db.execute(
        select(func.count(AppSignatureNormalized.id)).where(AppSignatureNormalized.enabled == True)
    )).scalar() or 0
    total_local = (await db.execute(
        select(func.count(LocalAppRule.id)).where(LocalAppRule.status.in_(("active", "testing")))
    )).scalar() or 0
    pending_feedback = (await db.execute(
        select(func.count(MisclassificationFeedback.id)).where(
            MisclassificationFeedback.status == "pending"
        )
    )).scalar() or 0
    active_versions = (await db.execute(
        select(func.count(CompiledRuleVersion.id)).where(
            CompiledRuleVersion.status == "active"
        )
    )).scalar() or 0

    return {
        "total_signatures": total_sigs,
        "total_normalized_signatures": total_normalized,
        "active_local_rules": total_local,
        "pending_feedback": pending_feedback,
        "active_compiled_versions": active_versions,
    }
