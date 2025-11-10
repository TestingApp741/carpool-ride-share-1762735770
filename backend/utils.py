import os
import re
import logging
import threading
from typing import Optional, Any, Dict
from functools import lru_cache
from hashlib import sha256
from base64 import urlsafe_b64encode, urlsafe_b64decode
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)
_lock = threading.Lock()


class EnvironmentConfig:
    """
    Singleton class to load and cache environment variables securely.
    Ensures sensitive keys are never logged or exposed.
    """
    _instance = None
    _cache: Dict[str, Optional[str]] = {}

    def __new__(cls):
        if cls._instance is None:
            with _lock:
                if cls._instance is None:
                    cls._instance = super(EnvironmentConfig, cls).__new__(cls)
        return cls._instance

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        if key in self._cache:
            return self._cache[key]
        value = os.getenv(key, default)
        self._cache[key] = value
        return value


env_config = EnvironmentConfig()


def get_openai_api_key() -> Optional[str]:
    """
    Securely retrieve the OpenAI API key from environment variables.
    Never logs or exposes the key.
    """
    return env_config.get("OPENAI_API_KEY")


def hash_password(password: str, salt: Optional[bytes] = None) -> Dict[str, Any]:
    """
    Hash a password using PBKDF2-HMAC-SHA256 with a salt.
    Returns a dictionary containing the salt and the derived key, both base64-url encoded.
    """
    if not password or not isinstance(password, str):
        raise ValueError("Password must be a non-empty string.")

    backend = default_backend()
    salt = salt or os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
        backend=backend
    )
    key = kdf.derive(password.encode('utf-8'))
    return {
        "salt": urlsafe_b64encode(salt).decode('utf-8'),
        "key": urlsafe_b64encode(key).decode('utf-8')
    }


def verify_password(password: str, salt_b64: str, key_b64: str) -> bool:
    """
    Verify a password against the given salt and key.
    """
    if not all(isinstance(x, str) and x for x in [password, salt_b64, key_b64]):
        return False

    try:
        salt = urlsafe_b64decode(salt_b64.encode('utf-8'))
        key = urlsafe_b64decode(key_b64.encode('utf-8'))
    except Exception:
        return False

    backend = default_backend()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
        backend=backend
    )
    try:
        kdf.verify(password.encode('utf-8'), key)
        return True
    except Exception:
        return False


def generate_fernet_key(secret: str) -> bytes:
    """
    Generate a Fernet key from a secret string using SHA256 and base64-url encoding.
    """
    if not secret or not isinstance(secret, str):
        raise ValueError("Secret must be a non-empty string.")
    digest = sha256(secret.encode('utf-8')).digest()
    return urlsafe_b64encode(digest)


class EncryptionManager:
    """
    Facade for encryption and decryption operations using Fernet symmetric encryption.
    Thread-safe for concurrent use.
    """

    def __init__(self, secret: str):
        if not secret:
            raise ValueError("Encryption secret must be provided.")
        self._key = generate_fernet_key(secret)
        self._fernet = Fernet(self._key)
        self._lock = threading.Lock()

    def encrypt(self, data: bytes) -> bytes:
        """
        Encrypt bytes data and return the encrypted token.
        """
        if not isinstance(data, bytes):
            raise TypeError("Data to encrypt must be bytes.")
        with self._lock:
            return self._fernet.encrypt(data)

    def decrypt(self, token: bytes) -> Optional[bytes]:
        """
        Decrypt bytes token and return the original data.
        Returns None if decryption fails.
        """
        if not isinstance(token, bytes):
            raise TypeError("Token to decrypt must be bytes.")
        with self._lock:
            try:
                return self._fernet.decrypt(token)
            except InvalidToken:
                logger.warning("Invalid token provided for decryption.")
                return None


def validate_email(email: str) -> bool:
    """
    Validate an email address using a regex pattern.
    Returns True if valid, False otherwise.
    """
    if not isinstance(email, str) or not email:
        return False
    email_regex = re.compile(
        r"(^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$)"
    )
    return bool(email_regex.match(email))


def validate_phone_number(phone: str) -> bool:
    """
    Validate a phone number.
    Accepts international formats with optional +, digits, spaces, dashes, and parentheses.
    Returns True if valid, False otherwise.
    """
    if not isinstance(phone, str) or not phone:
        return False
    phone_regex = re.compile(
        r"^\+?[\d\s\-()]{7,20}$"
    )
    return bool(phone_regex.match(phone))


def validate_non_empty_string(value: Any, max_length: Optional[int] = None) -> bool:
    """
    Validate that a value is a non-empty string and optionally check max length.
    """
    if not isinstance(value, str) or not value.strip():
        return False
    if max_length is not None and len(value.strip()) > max_length:
        return False
    return True


def validate_positive_integer(value: Any) -> bool:
    """
    Validate that a value is a positive integer.
    """
    if isinstance(value, int) and value > 0:
        return True
    if isinstance(value, str) and value.isdigit():
        return int(value) > 0
    return False


def safe_get_env_var(key: str, default: Optional[str] = None) -> Optional[str]:
    """
    Safely get an environment variable without logging or exposing its value.
    """
    return env_config.get(key, default)


def secure_compare(val1: str, val2: str) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    """
    if not isinstance(val1, str) or not isinstance(val2, str):
        return False
    if len(val1) != len(val2):
        return False
    result = 0
    for x, y in zip(val1.encode('utf-8'), val2.encode('utf-8')):
        result |= x ^ y
    return result == 0


def sanitize_input_string(value: Any, max_length: int = 255) -> str:
    """
    Sanitize input string by stripping whitespace and truncating to max_length.
    Raises ValueError if input is not a string or empty after stripping.
    """
    if not isinstance(value, str):
        raise ValueError("Input must be a string.")
    sanitized = value.strip()
    if not sanitized:
        raise ValueError("Input string cannot be empty or whitespace.")
    if len(sanitized) > max_length:
        sanitized = sanitized[:max_length]
    return sanitized


def validate_price(value: Any) -> bool:
    """
    Validate that a price is a positive float or integer.
    """
    try:
        price = float(value)
        return price > 0
    except (TypeError, ValueError):
        return False


def validate_datetime_string(value: str) -> bool:
    """
    Validate datetime string format YYYY-MM-DD HH:MM (24-hour).
    """
    if not isinstance(value, str):
        return False
    datetime_regex = re.compile(
        r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$"
    )
    if not datetime_regex.match(value):
        return False
    # Additional validation for realistic date/time could be added here
    return True


def validate_url(value: str) -> bool:
    """
    Basic URL validation.
    """
    if not isinstance(value, str):
        return False
    url_regex = re.compile(
        r'^(https?://)?'  # optional scheme
        r'(([A-Za-z0-9-]+\.)+[A-Za-z]{2,6})'  # domain
        r'(:\d+)?'  # optional port
        r'(/[\w./?%&=-]*)?$'  # path and query string
    )
    return bool(url_regex.match(value))


def validate_rating(value: Any) -> bool:
    """
    Validate rating as integer between 1 and 5 inclusive.
    """
    try:
        rating = int(value)
        return 1 <= rating <= 5
    except (TypeError, ValueError):
        return False