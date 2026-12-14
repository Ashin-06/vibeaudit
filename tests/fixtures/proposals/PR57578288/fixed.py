from fastapi import Depends, FastAPI

from .auth import require_admin

app = FastAPI()


@app.delete('/users/{uid}')
def delete_user(uid: int, user=Depends(require_admin)):
    return {'deleted': uid}
