import os


def read(name):
    return open(os.path.join('/data', name)).read()
