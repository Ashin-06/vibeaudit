def find(db, name):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")
