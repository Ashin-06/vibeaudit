import subprocess


def run(arg):
    return subprocess.run(["convert", arg])
