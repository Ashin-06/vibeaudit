from fastapi import Header, HTTPException


class User:
    def __init__(self, user_id: str):
        self.id = user_id


def current_user(authorization: str = Header(...)) -> User:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401)
    return User(authorization.removeprefix("Bearer "))
