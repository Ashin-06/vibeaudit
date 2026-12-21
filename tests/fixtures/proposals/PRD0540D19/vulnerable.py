from fastapi import FastAPI

app = FastAPI()


@app.delete('/users/{uid}')
def delete_user(uid: int):
    return {'deleted': uid}
