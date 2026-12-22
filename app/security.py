from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import secrets
from cryptography.fernet import Fernet, InvalidToken


@dataclass
class NoteRecord:
    note_id: str
    ciphertext: bytes
    expires_at: datetime
    consumed: bool = False


class NoteVault:
    def __init__(self) -> None:
        self._key = Fernet.generate_key()
        self._fernet = Fernet(self._key)
        self._notes: dict[str, NoteRecord] = {}

    def create_note(self, plaintext: str, ttl_seconds: int = 3600) -> str:
        if not plaintext.strip():
            raise ValueError("Note content cannot be empty.")
        note_id = secrets.token_urlsafe(16)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        ciphertext = self._fernet.encrypt(plaintext.encode("utf-8"))
        self._notes[note_id] = NoteRecord(note_id=note_id, ciphertext=ciphertext, expires_at=expires_at)
        return note_id

    def reveal_note(self, note_id: str, deliberate_confirm: bool) -> str:
        if not deliberate_confirm:
            raise PermissionError("Deliberate confirmation is required to reveal the note.")
        record = self._notes.get(note_id)
        if not record:
            raise KeyError("Note not found.")
        if record.consumed:
            raise RuntimeError("Note has already been consumed.")
        if datetime.now(timezone.utc) >= record.expires_at:
            record.consumed = True
            raise TimeoutError("Note has expired.")

        record.consumed = True
        try:
            return self._fernet.decrypt(record.ciphertext).decode("utf-8")
        except InvalidToken as exc:
            raise RuntimeError("Failed to decrypt note.") from exc
