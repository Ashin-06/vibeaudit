class SpeakerRegistry:
    def __init__(self):
        self._speakers: dict[str, list[float]] = {}

    def list_speakers(self) -> list[str]:
        return sorted(self._speakers)
