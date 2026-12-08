"""Encryption and masking for Hubrise secrets.

Secrets are stored with an explicit ``enc:v1:`` prefix.  Legacy plaintext values are
accepted on read and are encrypted by the startup migration.
"""
from __future__ import annotations

import base64
import hashlib
import os
import urllib.parse

from cryptography.fernet import Fernet, InvalidToken

PREFIX = 'enc:v1:'


class SecretStoreError(RuntimeError):
    pass


class SecretStore:
    def __init__(self, key_path: str | None = None):
        configured = (os.getenv('HUBRISE_ENCRYPTION_KEY') or '').strip()
        self.key_path = key_path
        if configured:
            self._fernet = Fernet(self._normalise_key(configured))
        elif key_path:
            self._fernet = Fernet(self._load_or_create_key(key_path))
        else:
            # Useful for tests and one-off imports; production always supplies a path.
            self._fernet = Fernet(Fernet.generate_key())

    @staticmethod
    def _normalise_key(value: str) -> bytes:
        raw = value.encode('ascii')
        try:
            # A Fernet key is 32 bytes, urlsafe-base64 encoded.
            if len(base64.urlsafe_b64decode(raw)) == 32:
                return raw
        except Exception:
            pass
        # Accept a hex secret too; derive a stable Fernet key from it.
        digest = hashlib.sha256(raw).digest()
        return base64.urlsafe_b64encode(digest)

    @staticmethod
    def _load_or_create_key(path: str) -> bytes:
        directory = os.path.dirname(os.path.abspath(path)) or '.'
        os.makedirs(directory, exist_ok=True)
        try:
            with open(path, 'r', encoding='ascii') as fh:
                saved = fh.read().strip()
            if saved:
                return saved.encode('ascii')
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise SecretStoreError(f'could not read encryption key at {path}: {exc}') from exc

        key = Fernet.generate_key()
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            with open(path, 'r', encoding='ascii') as fh:
                saved = fh.read().strip()
            if saved:
                return saved.encode('ascii')
            raise SecretStoreError(f'encryption key at {path} is empty')
        except OSError as exc:
            raise SecretStoreError(f'could not create encryption key at {path}: {exc}') from exc
        with os.fdopen(fd, 'w', encoding='ascii') as fh:
            fh.write(key.decode('ascii'))
        return key

    def encrypt(self, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value)
        if text.startswith(PREFIX):
            return text
        return PREFIX + self._fernet.encrypt(text.encode('utf-8')).decode('ascii')

    def decrypt(self, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value)
        if not text.startswith(PREFIX):
            return text  # legacy plaintext, migrated at startup
        try:
            return self._fernet.decrypt(text[len(PREFIX):].encode('ascii')).decode('utf-8')
        except (InvalidToken, ValueError) as exc:
            raise SecretStoreError(
                'a stored secret could not be decrypted; the encryption key changed or the data is corrupt'
            ) from exc

    @staticmethod
    def is_encrypted(value: str | None) -> bool:
        return bool(value and str(value).startswith(PREFIX))


def mask_endpoint(value: str | None) -> str:
    """Return a safe label for an Apprise URL without exposing its token/path."""
    if not value:
        return ''
    parsed = urllib.parse.urlparse(str(value))
    scheme = (parsed.scheme or '').lower()
    if scheme in ('http', 'https') and parsed.hostname:
        host = parsed.hostname
        if parsed.port:
            host = f'{host}:{parsed.port}'
        return f'{scheme}://{host}/…'
    if scheme:
        return f'{scheme}://••••'
    return '••••'


def mask_token(value: str | None) -> str:
    if not value:
        return ''
    text = str(value)
    if len(text) <= 8:
        return '••••'
    return f'{text[:4]}…{text[-4:]}'


def random_key() -> str:
    """Generate a Fernet key for .env / documentation."""
    return Fernet.generate_key().decode('ascii')


def _secret_file_path(database_directory: str) -> str:
    return os.path.join(database_directory, '.hubrise_encryption_key')


def build_store(database_directory: str) -> SecretStore:
    return SecretStore(_secret_file_path(database_directory))
