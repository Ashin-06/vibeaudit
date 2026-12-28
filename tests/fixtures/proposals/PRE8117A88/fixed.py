from pathlib import Path

BASE = Path('/data').resolve()


def read(name):
    p = (BASE / name).resolve()
    if not p.is_relative_to(BASE):
        raise ValueError(name)
    return p.read_text()
