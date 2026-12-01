"""Desktop app (PySide6) around the agent service: setup, consent, status, privacy
settings, the tools it needs and the log. Start it with
`python -m eagleeye gui` or the packaged EagleEyeAgent.exe."""

from .app import main

__all__ = ["main"]
