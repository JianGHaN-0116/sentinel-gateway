"""
Sentinel Gateway — Authentication API
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import get_current_user
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password,
)
from app.models import AdminUser
from app.schemas import LoginRequest, MessageResponse, RefreshTokenRequest, TokenResponse

router = APIRouter()


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, db: AsyncSession = Depends(get_db)):
    """Authenticate and return JWT tokens."""
    result = await db.execute(
        select(AdminUser).where(
            AdminUser.username == req.username,
            AdminUser.is_active == True,
        )
    )
    user = result.scalar_one_or_none()

    if user is None or not verify_password(req.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    # Update last login
    user.last_login_at = datetime.now(timezone.utc)
    await db.commit()

    access_token = create_access_token(
        subject=user.username,
        extra_claims={
            "admin_id": user.id,
            "is_superuser": user.is_superuser,
        },
    )
    refresh_token = create_refresh_token(subject=user.username)

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=1800,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(req: RefreshTokenRequest, db: AsyncSession = Depends(get_db)):
    """Refresh an access token using a refresh token."""
    payload = decode_token(req.refresh_token)
    if payload is None or payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    username = payload.get("sub")
    result = await db.execute(
        select(AdminUser).where(
            AdminUser.username == username,
            AdminUser.is_active == True,
        )
    )
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    access_token = create_access_token(
        subject=user.username,
        extra_claims={
            "admin_id": user.id,
            "is_superuser": user.is_superuser,
        },
    )
    new_refresh = create_refresh_token(subject=user.username)

    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in=1800,
    )


@router.get("/me")
async def get_current_user_info(
    current_user: AdminUser = Depends(get_current_user),
):
    """Get current authenticated user information."""
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "full_name": current_user.full_name,
        "is_superuser": current_user.is_superuser,
        "mfa_enabled": current_user.mfa_enabled,
        "last_login_at": current_user.last_login_at,
    }


@router.post("/logout", response_model=MessageResponse)
async def logout(
    current_user: AdminUser = Depends(get_current_user),
):
    """Logout endpoint (token invalidation handled client-side)."""
    return MessageResponse(message="Logged out successfully")


@router.put("/me/password", response_model=MessageResponse)
async def change_password(
    current_password: str,
    new_password: str,
    current_user: AdminUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Change current user's password."""
    if not verify_password(current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    from app.core.security import hash_password

    current_user.password_hash = hash_password(new_password)
    await db.commit()

    return MessageResponse(message="Password changed successfully")
