"""
Sentinel Gateway — Authentication & Authorization Dependencies
"""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import decode_token
from app.models import AdminUser

security_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: AsyncSession = Depends(get_db),
) -> AdminUser:
    """Validate JWT and return current admin user."""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_token(credentials.credentials)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username: Optional[str] = payload.get("sub")
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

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

    return user


async def get_current_superuser(
    current_user: AdminUser = Depends(get_current_user),
) -> AdminUser:
    """Require superuser privileges."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Superuser privileges required",
        )
    return current_user


async def check_setup_completed(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
    db: AsyncSession = Depends(get_db),
) -> bool:
    """Check if system initialization is complete. Used as a middleware guard."""
    from app.models import SystemInitState

    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()

    if state is None or not state.initialized:
        # If not initialized, only allow access to setup endpoints
        # This is checked in the setup router itself
        return False
    return True


async def require_setup_completed(
    db: AsyncSession = Depends(get_db),
) -> bool:
    """Dependency that raises if setup is not completed."""
    from app.models import SystemInitState

    result = await db.execute(
        select(SystemInitState).order_by(SystemInitState.id.desc()).limit(1)
    )
    state = result.scalar_one_or_none()

    if state is None or not state.initialized:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="System setup not completed. Please complete the initialization wizard.",
        )
    return True
