import io

import soundfile as sf

MAX_FRAMES = 16000 * 60  # one minute at 16 kHz


def load_audio(raw: bytes):
    data, sr = sf.read(io.BytesIO(raw), dtype="float32", frames=MAX_FRAMES)
    return data, sr
