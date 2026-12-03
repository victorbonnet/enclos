"""The outbox as the plugin kept it before it kept a message's kind (base db6ff3ab,
`channels/hermes/enclos/outbox.py`), frozen here: what an upgrade finds on disk, and
what a plugin rolled back to it reads. Tests only; never imported by the plugin."""

import json
import os
import re

_NAME = re.compile(r"^(\d{12})-([0-9a-f-]{36})\.json$")


class LegacyOutbox:
    def __init__(self, folder, limit=1000):
        self._folder = folder
        self._limit = limit
        os.makedirs(folder, mode=0o700, exist_ok=True)

    def _entries(self):
        entries = []
        for name in os.listdir(self._folder):
            match = _NAME.match(name)
            if match:
                entries.append((int(match.group(1)), match.group(2), name))
        return sorted(entries)

    def put(self, message):
        entries = self._entries()
        if len(entries) >= self._limit:
            return False
        number = entries[-1][0] + 1 if entries else 1
        name = f"{number:012d}-{message['id']}.json"
        temporary = os.path.join(self._folder, f".{name}.tmp")
        with open(temporary, "w", encoding="utf-8") as f:
            json.dump(message, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, os.path.join(self._folder, name))
        return True

    def pending(self):
        messages = []
        for _, _, name in self._entries():
            try:
                with open(os.path.join(self._folder, name), encoding="utf-8") as f:
                    message = json.load(f)
                if not isinstance(message, dict):
                    raise ValueError("not a JSON object")
                messages.append(message)
            except (OSError, ValueError):
                os.replace(os.path.join(self._folder, name), os.path.join(self._folder, f"{name}.set-aside"))
        return messages

    def acknowledge(self, message_id):
        for _, entry_id, name in self._entries():
            if entry_id == message_id:
                os.unlink(os.path.join(self._folder, name))
                return True
        return False
