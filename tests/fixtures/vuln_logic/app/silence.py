class SilenceInspector:
    def inspect_with_asr(self, audio, sr):
        from faster_whisper import WhisperModel

        model = WhisperModel("tiny", device="cpu")
        segments, _ = model.transcribe(audio)
        return [s.text for s in segments]
