import io

import soundfile as sf


def load_audio(raw: bytes):
    data, sr = sf.read(io.BytesIO(raw), dtype="float32")  # expect: REL026
    return data, sr
