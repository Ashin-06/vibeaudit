from fastapi import Depends, HTTPException


def get_db():
    yield None


def get_current_user():
    return None


def require_admin(user=Depends(get_current_user)):
    if not user.is_admin:
        raise HTTPException(403)
    return user
