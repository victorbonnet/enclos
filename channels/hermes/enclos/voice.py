"""Spoken turns (ADR 0085, proposed): what the plugin asks of Hermes's speech.

A spoken turn's voice clip is transcribed by Hermes's speech-to-text, and its
answer is said by Hermes's own automatic speech for voice messages, which the
adapter sends as a `message.out` marked `spoken` (docs/protocol.md, Spoken
turns). Hermes's speech modules are not a plugin API: where one is missing or
has moved, the plugin does not name `voice`, and the app offers none.
"""

import logging
import os
from typing import Optional

from . import protocol
from .image_eligibility import _hello_scope

logger = logging.getLogger(__name__)

# The audio a spoken answer may be, by its file's extension: what Hermes's speech
# synthesis writes (MP3, or Ogg/Opus, WAV and M4A from some providers).
AUDIO_TYPES = {".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".opus": "audio/ogg", ".wav": "audio/wav",
               ".m4a": "audio/mp4"}
# Why a voice clip was not given to the agent, for the bridge's notice.
NOT_HEARD = "The voice clip could not be transcribed."
NOT_SPOKEN = "This agent's runtime cannot take a spoken message now."
# What Hermes's adapter must have for its automatic speech to answer a voice message.
_ADAPTER_SEAMS = ("_should_auto_tts_for_chat", "play_tts")


def audio_type(path: str) -> Optional[str]:
    """The media type of a spoken answer's audio file, or None when it is not one."""
    return AUDIO_TYPES.get(os.path.splitext(path)[1].lower())


def voice_type():
    """Hermes's type for a message that came as speech, or None where it has none."""
    try:
        from gateway.platforms.event import MessageType
        return getattr(MessageType, "VOICE", None)
    except Exception:
        return None


def available(adapter) -> bool:
    """Whether this agent's Hermes hears and speaks: its speech-to-text is enabled, its
    text-to-speech can run, and its adapter speaks its answers to voice messages. Read in
    the agent's own profile scope, as its settings and its providers' keys are the
    profile's. Anything missing, or any failure, is a no. It may read files and probe
    providers: run it off the event loop."""
    try:
        from gateway.platforms.base import BasePlatformAdapter
        from speech.transcription.transcriber import is_stt_enabled, transcribe_audio
        from tools.tts_tool import check_tts_requirements
        if voice_type() is None or not callable(transcribe_audio):
            return False
        if not all(callable(getattr(BasePlatformAdapter, seam, None)) for seam in _ADAPTER_SEAMS):
            return False
        # The gateway's own switch for transcribing what people send it.
        runner = getattr(adapter, "gateway_runner", None)
        if getattr(getattr(runner, "config", None), "stt_enabled", True) is False:
            return False
        with _hello_scope(adapter, None):
            return bool(is_stt_enabled()) and _stt_provider_found() and bool(check_tts_requirements())
    except Exception:
        logger.debug("[enclos] Hermes's speech could not be read; the agent takes no spoken turn", exc_info=True)
        return False


def _stt_provider_found() -> bool:
    """Whether Hermes's speech-to-text would run on a provider: enabled by default, it has
    none until a local backend is installed or a provider's key is set, and every clip
    would then fail. Read with Hermes's own resolver (`_get_provider`, which its status
    probes use: it installs nothing and calls no provider), a private helper: where it
    or its config reader is missing, the enabled switch decides alone, as before."""
    from speech.transcription import transcriber
    resolve = getattr(transcriber, "_get_provider", None)
    load = getattr(transcriber, "_load_stt_config", None)
    if not callable(resolve) or not callable(load):
        return True
    provider = resolve(load())
    return isinstance(provider, str) and provider.strip().lower() not in ("", "none")


def heard(adapter, path: str) -> Optional[str]:
    """The words Hermes's speech-to-text hears in the voice clip at `path`, as
    `message.heard` carries them (`protocol.heard_text`); None when it fails or hears
    none. It never raises. It blocks for as long as the transcription takes: run it
    off the event loop."""
    try:
        from speech.transcription.transcriber import transcribe_audio
        with _hello_scope(adapter, None):
            # Hermes's own call for a voice message a platform hands its gateway.
            result = transcribe_audio(path, None, "gateway")
    except Exception:
        logger.warning("[enclos] A voice clip could not be transcribed", exc_info=True)
        return None
    if not isinstance(result, dict) or not result.get("success"):
        logger.info("[enclos] A voice clip was not transcribed: %s",
                    result.get("error", "unknown error") if isinstance(result, dict) else "no result")
        return None
    return protocol.heard_text(result.get("transcript"))
