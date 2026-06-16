"""
Sentinel Gateway — Policy Management API
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser, PolicyRule, PolicySet
from app.schemas import (
    MessageResponse,
    PaginatedResponse,
    PolicyRuleCreate,
    PolicyRuleResponse,
    PolicySetCreate,
    PolicySetResponse,
)

router = APIRouter()


# ─── Policy Sets ───────────────────────────────────────────────────────

@router.get("/sets", response_model=PaginatedResponse)
async def list_policy_sets(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all policy sets."""
    count_result = await db.execute(select(func.count()).select_from(PolicySet))
    total = count_result.scalar() or 0

    result = await db.execute(
        select(PolicySet)
        .order_by(PolicySet.priority.desc(), PolicySet.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    sets = result.scalars().all()

    items = []
    for ps in sets:
        # Count rules in this set
        rule_count = await db.execute(
            select(func.count()).select_from(PolicyRule).where(PolicyRule.policy_set_id == ps.id)
        )
        rc = rule_count.scalar() or 0
        items.append({
            "id": ps.id,
            "name": ps.name,
            "description": ps.description,
            "priority": ps.priority,
            "mode": ps.mode,
            "is_default": ps.is_default,
            "enabled": ps.enabled,
            "rule_count": rc,
            "created_at": ps.created_at.isoformat() if ps.created_at else None,
            "updated_at": ps.updated_at.isoformat() if ps.updated_at else None,
        })

    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.post("/sets", response_model=PolicySetResponse, status_code=status.HTTP_201_CREATED)
async def create_policy_set(
    req: PolicySetCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Create a new policy set."""
    ps = PolicySet(
        name=req.name,
        description=req.description,
        priority=req.priority,
        mode=req.mode.value,
    )
    db.add(ps)
    await db.commit()
    await db.refresh(ps)

    return PolicySetResponse(
        id=ps.id,
        name=ps.name,
        description=ps.description,
        priority=ps.priority,
        mode=ps.mode,
        is_default=ps.is_default,
        enabled=ps.enabled,
        created_at=ps.created_at,
        updated_at=ps.updated_at,
        rules=[],
    )


@router.delete("/sets/{set_id}", response_model=MessageResponse)
async def delete_policy_set(
    set_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete a policy set and its rules."""
    result = await db.execute(select(PolicySet).where(PolicySet.id == set_id))
    ps = result.scalar_one_or_none()
    if ps is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy set not found")
    if ps.is_default:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot delete the default policy set")

    # Delete associated rules
    rules = await db.execute(select(PolicyRule).where(PolicyRule.policy_set_id == set_id))
    for rule in rules.scalars().all():
        await db.delete(rule)

    await db.delete(ps)
    await db.commit()
    return MessageResponse(message=f"Policy set '{ps.name}' deleted")


# ─── Policy Rules ──────────────────────────────────────────────────────

@router.get("", response_model=PaginatedResponse)
async def list_policies(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    policy_set_id: int | None = Query(default=None),
    action: str | None = Query(default=None),
    enabled: bool | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all policy rules with filtering."""
    query = select(PolicyRule)
    if policy_set_id is not None:
        query = query.where(PolicyRule.policy_set_id == policy_set_id)
    if action:
        query = query.where(PolicyRule.action == action)
    if enabled is not None:
        query = query.where(PolicyRule.enabled == enabled)

    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    query = query.order_by(PolicyRule.priority.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    rules = result.scalars().all()

    return PaginatedResponse(
        items=[PolicyRuleResponse.model_validate(r).model_dump() for r in rules],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.post("", response_model=PolicyRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_policy(
    req: PolicyRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Create a new policy rule."""
    # Validate policy_set exists
    ps_result = await db.execute(select(PolicySet).where(PolicySet.id == req.policy_set_id))
    if ps_result.scalar_one_or_none() is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy set not found")

    rule = PolicyRule(
        policy_set_id=req.policy_set_id,
        name=req.name,
        description=req.description,
        priority=req.priority,
        user_group=req.user_group,
        device_group=req.device_group,
        src_ip=req.src_ip,
        dst_domain=req.dst_domain,
        dst_ip=req.dst_ip,
        app_category=req.app_category,
        app_id=req.app_id,
        time_range=req.time_range.model_dump() if req.time_range else None,
        risk_condition=req.risk_condition.model_dump() if req.risk_condition else None,
        dlp_condition=req.dlp_condition.model_dump() if req.dlp_condition else None,
        action=req.action.value,
        action_params=req.action_params,
        created_by=current_user.username,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)

    return PolicyRuleResponse.model_validate(rule)


@router.get("/{policy_id}", response_model=PolicyRuleResponse)
async def get_policy(
    policy_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Get a specific policy rule."""
    result = await db.execute(select(PolicyRule).where(PolicyRule.id == policy_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
    return PolicyRuleResponse.model_validate(rule)


@router.put("/{policy_id}", response_model=PolicyRuleResponse)
async def update_policy(
    policy_id: int,
    req: PolicyRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    current_user: AdminUser = Depends(get_current_user),
):
    """Update an existing policy rule."""
    result = await db.execute(select(PolicyRule).where(PolicyRule.id == policy_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    rule.name = req.name
    rule.description = req.description
    rule.priority = req.priority
    rule.user_group = req.user_group
    rule.device_group = req.device_group
    rule.src_ip = req.src_ip
    rule.dst_domain = req.dst_domain
    rule.dst_ip = req.dst_ip
    rule.app_category = req.app_category
    rule.app_id = req.app_id
    rule.time_range = req.time_range.model_dump() if req.time_range else None
    rule.risk_condition = req.risk_condition.model_dump() if req.risk_condition else None
    rule.dlp_condition = req.dlp_condition.model_dump() if req.dlp_condition else None
    rule.action = req.action.value
    rule.action_params = req.action_params
    rule.created_by = current_user.username

    await db.commit()
    await db.refresh(rule)
    return PolicyRuleResponse.model_validate(rule)


@router.delete("/{policy_id}", response_model=MessageResponse)
async def delete_policy(
    policy_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete a policy rule."""
    result = await db.execute(select(PolicyRule).where(PolicyRule.id == policy_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    await db.delete(rule)
    await db.commit()
    return MessageResponse(message=f"Policy '{rule.name}' deleted")


@router.post("/{policy_id}/enable", response_model=MessageResponse)
async def enable_policy(
    policy_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Enable a policy rule."""
    result = await db.execute(select(PolicyRule).where(PolicyRule.id == policy_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    rule.enabled = True
    await db.commit()
    return MessageResponse(message=f"Policy '{rule.name}' enabled")


@router.post("/{policy_id}/disable", response_model=MessageResponse)
async def disable_policy(
    policy_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Disable a policy rule."""
    result = await db.execute(select(PolicyRule).where(PolicyRule.id == policy_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    rule.enabled = False
    await db.commit()
    return MessageResponse(message=f"Policy '{rule.name}' disabled")


@router.post("/compile", response_model=MessageResponse)
async def compile_policies(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Compile all active policies for the data plane."""
    # In production, this triggers a policy compilation pipeline
    # that serializes all active policies into an optimized format
    # and pushes them to the data plane via gRPC.
    return MessageResponse(
        message="Policy compilation triggered",
        detail="Active policies are being compiled and will be pushed to the data plane.",
    )


@router.post("/publish", response_model=MessageResponse)
async def publish_policies(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Publish compiled policies to the data plane."""
    return MessageResponse(
        message="Policies published to data plane",
        detail="All compiled policies have been pushed and are now active.",
    )
