class SilenceInspector:
    def __init__(self):
        from faster_whisper import WhisperModel

        self._model = WhisperModel("tiny", device="cpu")

    def inspect_with_asr(self, audio, sr):
        segments, _ = self._model.transcribe(audio)
        return [s.text for s in segments]
