import subprocess


def run(arg):
    return subprocess.run(f"convert {arg}", shell=True)
