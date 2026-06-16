"""
Sentinel Gateway — DLP (Data Loss Prevention) API
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser
from app.models.policy import DLPPolicyTemplate, DLPRule, DLPRuleGroup
from app.schemas import (
    DLPRuleCreate,
    DLPRuleResponse,
    MessageResponse,
    PaginatedResponse,
)

router = APIRouter()


# ─── DLP Rule Groups ───────────────────────────────────────────────────

@router.get("/groups")
async def list_rule_groups(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all DLP rule groups."""
    result = await db.execute(
        select(DLPRuleGroup).order_by(DLPRuleGroup.name)
    )
    groups = result.scalars().all()
    return [
        {
            "id": g.id,
            "name": g.name,
            "description": g.description,
            "template": g.template,
            "enabled": g.enabled,
            "created_at": g.created_at.isoformat() if g.created_at else None,
        }
        for g in groups
    ]


@router.post("/groups", status_code=status.HTTP_201_CREATED)
async def create_rule_group(
    name: str,
    description: str | None = None,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Create a new DLP rule group."""
    group = DLPRuleGroup(name=name, description=description)
    db.add(group)
    await db.commit()
    await db.refresh(group)
    return {"id": group.id, "name": group.name, "description": group.description}


# ─── DLP Rules ─────────────────────────────────────────────────────────

@router.get("/rules", response_model=PaginatedResponse)
async def list_dlp_rules(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    group_id: int | None = Query(default=None),
    sensitive_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all DLP rules with filtering."""
    query = select(DLPRule)
    if group_id is not None:
        query = query.where(DLPRule.rule_group_id == group_id)
    if sensitive_type:
        query = query.where(DLPRule.sensitive_type == sensitive_type)
    if risk_level:
        query = query.where(DLPRule.risk_level == risk_level)

    count_query = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_query)).scalar() or 0

    query = query.order_by(DLPRule.risk_level.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    rules = result.scalars().all()

    return PaginatedResponse(
        items=[DLPRuleResponse.model_validate(r).model_dump() for r in rules],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.post("/rules", response_model=DLPRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_dlp_rule(
    req: DLPRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Create a new DLP detection rule."""
    rule = DLPRule(
        rule_group_id=req.rule_group_id,
        name=req.name,
        rule_type=req.rule_type,
        pattern=req.pattern,
        keywords=req.keywords,
        file_extensions=req.file_extensions,
        file_mime_types=req.file_mime_types,
        sensitive_type=req.sensitive_type.value,
        risk_level=req.risk_level.value,
        action=req.action.value,
        masking_pattern=req.masking_pattern,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    return DLPRuleResponse.model_validate(rule)


@router.put("/rules/{rule_id}", response_model=DLPRuleResponse)
async def update_dlp_rule(
    rule_id: int,
    req: DLPRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Update an existing DLP rule."""
    result = await db.execute(select(DLPRule).where(DLPRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="DLP rule not found")

    for field, value in req.model_dump(exclude_unset=True).items():
        if hasattr(rule, field):
            setattr(rule, field, value.value if hasattr(value, 'value') else value)

    await db.commit()
    await db.refresh(rule)
    return DLPRuleResponse.model_validate(rule)


@router.delete("/rules/{rule_id}", response_model=MessageResponse)
async def delete_dlp_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Delete a DLP rule."""
    result = await db.execute(select(DLPRule).where(DLPRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="DLP rule not found")

    await db.delete(rule)
    await db.commit()
    return MessageResponse(message=f"DLP rule '{rule.name}' deleted")


@router.post("/rules/{rule_id}/enable", response_model=MessageResponse)
async def enable_dlp_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Enable a DLP rule."""
    result = await db.execute(select(DLPRule).where(DLPRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    rule.enabled = True
    await db.commit()
    return MessageResponse(message=f"DLP rule '{rule.name}' enabled")


@router.post("/rules/{rule_id}/disable", response_model=MessageResponse)
async def disable_dlp_rule(
    rule_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Disable a DLP rule."""
    result = await db.execute(select(DLPRule).where(DLPRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    rule.enabled = False
    await db.commit()
    return MessageResponse(message=f"DLP rule '{rule.name}' disabled")


# ─── Templates ─────────────────────────────────────────────────────────

@router.get("/templates")
async def list_templates(
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """List all DLP policy templates."""
    result = await db.execute(select(DLPPolicyTemplate).order_by(DLPPolicyTemplate.name))
    templates = result.scalars().all()
    return [
        {
            "id": t.id,
            "name": t.name,
            "description": t.description,
            "template_type": t.template_type,
            "is_builtin": t.is_builtin,
        }
        for t in templates
    ]


# ─── DLP Events ────────────────────────────────────────────────────────

@router.get("/events", response_model=PaginatedResponse)
async def list_dlp_events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    start_time: str | None = Query(default=None),
    end_time: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    sensitive_type: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    """Query DLP events from ClickHouse."""
    from app.core.database import get_ch_engine
    from sqlalchemy import text

    ch_engine = get_ch_engine()
    conditions = ["1=1"]
    params = {}

    if start_time:
        conditions.append("timestamp >= :start_time")
        params["start_time"] = start_time
    if end_time:
        conditions.append("timestamp <= :end_time")
        params["end_time"] = end_time
    if risk_level:
        conditions.append("risk_level = :risk_level")
        params["risk_level"] = risk_level
    if sensitive_type:
        conditions.append("sensitive_type = :sensitive_type")
        params["sensitive_type"] = sensitive_type
    if user_id:
        conditions.append("user_id = :user_id")
        params["user_id"] = user_id

    where_clause = " AND ".join(conditions)

    try:
        with ch_engine.connect() as conn:
            count_result = conn.execute(
                text(f"SELECT count() FROM dlp_events WHERE {where_clause}"),
                params,
            )
            total = count_result.scalar() or 0

            result = conn.execute(
                text(
                    f"SELECT * FROM dlp_events WHERE {where_clause} "
                    f"ORDER BY timestamp DESC LIMIT :limit OFFSET :offset"
                ),
                {**params, "limit": page_size, "offset": (page - 1) * page_size},
            )
            rows = result.fetchall()
            columns = result.keys()

            items = [dict(zip(columns, row)) for row in rows]
            # Convert datetime objects
            for item in items:
                for k, v in item.items():
                    if hasattr(v, "isoformat"):
                        item[k] = v.isoformat()

            return PaginatedResponse(
                items=items,
                total=total,
                page=page,
                page_size=page_size,
                total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
            )
    except Exception:
        # ClickHouse might not be available yet
        return PaginatedResponse(items=[], total=0, page=page, page_size=page_size, total_pages=0)
