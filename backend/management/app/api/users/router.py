"""
Sentinel Gateway — Users API
"""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user, require_setup_completed
from app.core.database import get_db
from app.models import AdminUser, NetworkUser
from app.schemas import MessageResponse, PaginatedResponse

router = APIRouter()


class UserCreate(BaseModel):
    username: str = Field(..., min_length=1, max_length=128)
    display_name: str | None = Field(None, max_length=256)
    email: str | None = Field(None, max_length=256)
    department: str | None = Field(None, max_length=256)
    role: str | None = Field(None, max_length=128)
    user_group: str | None = Field(None, max_length=128)


@router.get("", response_model=PaginatedResponse)
async def list_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    search: str | None = Query(default=None),
    user_group: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    query = select(NetworkUser)
    if search:
        query = query.where(
            (NetworkUser.username.ilike(f"%{search}%"))
            | (NetworkUser.display_name.ilike(f"%{search}%"))
        )
    if user_group:
        query = query.where(NetworkUser.user_group == user_group)

    count_q = select(func.count()).select_from(query.subquery())
    total = (await db.execute(count_q)).scalar() or 0
    query = query.order_by(NetworkUser.risk_score.desc()).offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    users = result.scalars().all()

    return PaginatedResponse(
        items=[{
            "id": u.id, "username": u.username, "display_name": u.display_name,
            "email": u.email, "department": u.department, "role": u.role,
            "user_group": u.user_group, "risk_score": u.risk_score,
            "risk_level": u.risk_level, "is_active": u.is_active,
            "created_at": u.created_at.isoformat() if u.created_at else None,
        } for u in users],
        total=total, page=page, page_size=page_size,
        total_pages=(total + page_size - 1) // page_size if total > 0 else 1,
    )


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_user(
    req: UserCreate,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    existing = await db.execute(select(NetworkUser).where(NetworkUser.username == req.username))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists")

    user = NetworkUser(
        username=req.username, display_name=req.display_name,
        email=req.email, department=req.department,
        role=req.role, user_group=req.user_group,
        is_active=True, risk_score=0, risk_level="low",
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {"id": user.id, "username": user.username, "message": "User created"}


@router.delete("/{user_id}", response_model=MessageResponse)
async def delete_user(
    user_id: int,
    db: AsyncSession = Depends(get_db),
    _: bool = Depends(require_setup_completed),
    _user: AdminUser = Depends(get_current_user),
):
    result = await db.execute(select(NetworkUser).where(NetworkUser.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    await db.delete(user)
    await db.commit()
    return MessageResponse(message=f"User '{user.username}' deleted")
