from __future__ import annotations

import binascii
import hashlib
import hmac
import json
import os
import re
import struct
from base64 import b64decode, b64encode
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

AES_GCM_PASSPHRASE = "AES-GCM"
RSA_HYBRID = "RSA-HYBRID"
SUPPORTED_ALGORITHMS = (AES_GCM_PASSPHRASE, RSA_HYBRID)

AES_KEY_BYTES = 32
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16
SCRYPT_SALT_BYTES = 16
# Cost written into new passphrase wrappings: ~300 ms and 64 MiB per derivation.
# 2**17 was measured and rejected — ~600 ms and 128 MiB, and this KDF runs on
# every passphrase decrypt rather than only at login, so a handful of
# concurrent decrypts could exhaust a small host.
SCRYPT_N = 2**16
SCRYPT_R = 8
SCRYPT_P = 1
# Weakest cost still accepted on an existing file. Kept separate from SCRYPT_N:
# when the validator compared against the *current* default, raising the default
# would have rejected every file already written at the old one.
MIN_SCRYPT_N = 2**14
# Cost every release before 3.1 wrote. Envelopes that predate explicit KDF
# parameters fall back to this — never to the current default, which would
# derive the wrong key for them.
LEGACY_SCRYPT_N = 2**14
# Wrap metadata travels with the ciphertext, so every parameter below is
# attacker-controlled on any .ies file or restored backup. These ceilings keep a
# hostile blob from steering Scrypt into a memory-exhaustion DoS.
MAX_PASSPHRASE_BYTES = 1024
MAX_SCRYPT_MEMORY_BYTES = 256 * 1024 * 1024
MAX_SCRYPT_WORK_FACTOR = 2**22
IES_MAGIC = b"IES1"
WRAP_SCRYPT = "scrypt-aes-gcm"
WRAP_RSA = "rsa-oaep-sha256"
WRAP_TYPES = (WRAP_SCRYPT, WRAP_RSA)

# Envelope versions this code can open. Version 1 is the original format whose
# AAD is rebuilt from the legacy ``aad`` dict. Version 3 seals a structured
# ``context``. Version 4 seals the same context and also commits to the key
# (below). Version 2 is deliberately skipped: the discarded v1.0 lineage of
# this project wrote ``"version": 2`` with an incompatible layout.
ENVELOPE_V1 = 1
ENVELOPE_V3 = 3
ENVELOPE_V4 = 4
CURRENT_ENVELOPE_VERSION = ENVELOPE_V4
SUPPORTED_ENVELOPE_VERSIONS = frozenset({ENVELOPE_V1, ENVELOPE_V3, ENVELOPE_V4})
# Versions whose AAD is a sealed ``context``; the only versions ever written.
SEALED_CONTEXT_VERSIONS = frozenset({ENVELOPE_V3, ENVELOPE_V4})
CONTEXT_AAD_PREFIX = b"IES-CONTEXT-V3\x00"
CONTEXT_AAD_PREFIX_V4 = b"IES-CONTEXT-V4\x00"
_CONTEXT_AAD_PREFIXES = {ENVELOPE_V3: CONTEXT_AAD_PREFIX, ENVELOPE_V4: CONTEXT_AAD_PREFIX_V4}
# AES-GCM is not key-committing: one ciphertext can be built to authenticate
# under two different keys, so an owner could give two share recipients two
# keys that open the same stored blob as two different pictures. Version 4
# derives the GCM key from the data key with HKDF and stores a commitment over
# the data key, the nonce, and the sealed context; a key that does not
# reproduce the commitment is refused before GCM runs.
KEY_COMMITMENT_BYTES = 32
V4_HKDF_SALT = b"IES-V4"
V4_IMAGE_KEY_INFO = b"IES-V4\x00image-key"
V4_COMMITMENT_INFO = b"IES-V4\x00key-commitment\x00"
MAX_METADATA_BYTES = 64 * 1024
MAX_CONTEXT_BYTES = 4096
CONTEXT_SOURCES = frozenset({"web", "cli", "browser"})
_ASSET_ID = re.compile(r"[0-9a-f]{32}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# Version 3 envelopes are closed: every byte of the header either feeds the
# AAD, the key unwrap, or an integrity check, so no field can be edited (or a
# key renamed so a default kicks in) without decryption failing.
V3_ENVELOPE_KEYS = frozenset(
    {"version", "algorithm", "image_nonce", "key_wrap", "context", "ciphertext_sha256"}
)
V4_ENVELOPE_KEYS = V3_ENVELOPE_KEYS | {"key_commitment"}
WRAP_KEYS = {
    WRAP_SCRYPT: frozenset({"type", "salt", "nonce", "wrapped_key", "n", "r", "p"}),
    WRAP_RSA: frozenset({"type", "wrapped_key"}),
}
RSA_KEY_BITS = 3072
RSA_WRAPPED_KEY_BYTES = RSA_KEY_BITS // 8

# Account RSA private keys. OpenSSL's encrypted PKCS#8 (what
# BestAvailableEncryption writes) derives its key with PBKDF2-HMAC-SHA256 at
# 2,048 iterations, which made the private key — the secret behind every
# RSA-hybrid image and every share — the cheapest thing on disk to brute-force.
# Keys are now sealed like a data key: Scrypt derives an AES-256-GCM key, the
# unencrypted PKCS#8 DER is the plaintext, and the header is the AAD, so the
# browser can open the same file with WebCrypto.
PRIVATE_KEY_FORMAT = "ies-private-key"
PRIVATE_KEY_VERSION = 1
PRIVATE_KEY_AAD_PREFIX = b"IES-PRIVATE-KEY-V1\x00"
PRIVATE_KEY_FIELDS = frozenset({"format", "version", "owner", "kdf", "nonce", "ciphertext"})
PRIVATE_KEY_KDF_FIELDS = frozenset({"type", "salt", "n", "r", "p"})
MAX_PRIVATE_KEY_BYTES = 16 * 1024


class CryptoError(Exception):
    """Raised when encryption or decryption cannot be completed safely."""


@dataclass(frozen=True)
class EncryptionResult:
    ciphertext: bytes
    metadata: dict[str, Any]


def generate_rsa_key_pair(
    passphrase: str, *, owner: int | None = None, pem: bool = False
) -> tuple[bytes, bytes]:
    """Generate an RSA-3072 key pair: (protected private key, public key PEM).

    The private key is sealed with ``wrap_private_key``. ``pem=True`` writes
    OpenSSL-compatible encrypted PKCS#8 instead, for interoperability only:
    that format is about a thousand times cheaper to brute-force.
    """
    if not passphrase:
        raise CryptoError("A passphrase is required to protect the private key.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_BITS)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if pem:
        private_blob = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
        )
    else:
        private_blob = wrap_private_key(private_key, passphrase, owner=owner)
    return private_blob, public_pem


def wrap_private_key(
    private_key: rsa.RSAPrivateKey, passphrase: str, *, owner: int | None = None
) -> bytes:
    """Seal an RSA private key with Scrypt + AES-256-GCM.

    ``owner`` (an account id) is recorded and sealed into the AAD, so a key
    file moved into another account's slot is refused rather than used.
    """
    salt = os.urandom(SCRYPT_SALT_BYTES)
    n, r, p = SCRYPT_N, SCRYPT_R, SCRYPT_P
    header: dict[str, Any] = {
        "format": PRIVATE_KEY_FORMAT,
        "version": PRIVATE_KEY_VERSION,
        "kdf": {"type": "scrypt", "salt": _b64encode(salt), "n": n, "r": r, "p": p},
    }
    if owner is not None:
        _check_key_owner(owner)
        header["owner"] = owner
    key = _derive_passphrase_key(passphrase, salt, n=n, r=r, p=p, label="Private key passphrase")
    nonce = os.urandom(GCM_NONCE_BYTES)
    der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    sealed = AESGCM(key).encrypt(nonce, der, _private_key_aad(header))
    return canonical_json({**header, "nonce": _b64encode(nonce), "ciphertext": _b64encode(sealed)})


def load_private_key(
    blob: bytes, passphrase: str | None, *, owner: int | None = None
) -> rsa.RSAPrivateKey:
    """Open a private key sealed by ``wrap_private_key``, or a legacy PEM.

    With ``owner`` set, a sealed key recorded for a different account is
    refused. Legacy PEM files carry no owner.
    """
    if not isinstance(passphrase, str) or not passphrase:
        raise CryptoError("RSA hybrid decryption requires the private key passphrase.")
    if is_legacy_private_key(blob):
        try:
            key = serialization.load_pem_private_key(blob, password=passphrase.encode("utf-8"))
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise CryptoError("Private key passphrase is invalid.") from exc
    else:
        wrapped = _parse_private_key(blob)
        if owner is not None and wrapped.get("owner") != owner:
            raise CryptoError("This private key does not belong to this account.")
        kdf = wrapped["kdf"]
        wrapping_key = _derive_passphrase_key(
            passphrase,
            _b64decode(kdf["salt"]),
            n=kdf["n"],
            r=kdf["r"],
            p=kdf["p"],
            label="Private key passphrase",
        )
        try:
            der = AESGCM(wrapping_key).decrypt(
                _b64decode(wrapped["nonce"]),
                _b64decode(wrapped["ciphertext"]),
                _private_key_aad(wrapped),
            )
        except InvalidTag as exc:
            raise CryptoError("Private key passphrase is invalid.") from exc
        try:
            key = serialization.load_der_private_key(der, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise CryptoError("The stored private key is damaged.") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CryptoError("The stored private key is not an RSA private key.")
    return key


def rewrap_private_key(
    blob: bytes, old_passphrase: str, new_passphrase: str, *, owner: int | None = None
) -> bytes:
    """Open a private key (sealed or legacy PEM) and seal it under a new passphrase."""
    if not new_passphrase:
        raise CryptoError("A passphrase is required to protect the private key.")
    try:
        private_key = load_private_key(blob, old_passphrase, owner=owner)
    except CryptoError as exc:
        if "does not belong" in str(exc):
            raise
        raise CryptoError("Current password is invalid.") from exc
    return wrap_private_key(private_key, new_passphrase, owner=owner)


def is_legacy_private_key(blob: bytes) -> bool:
    """True for an OpenSSL PEM file written before keys were Scrypt-sealed."""
    return blob.lstrip().startswith(b"-----BEGIN")


def private_key_owner(blob: bytes) -> int | None:
    """The account a sealed key is bound to, checked structurally (no passphrase).

    ``None`` for legacy PEM files and for sealed keys made without an owner.
    The owner is also in the AAD, so editing it breaks decryption.
    """
    if is_legacy_private_key(blob):
        return None
    owner = _parse_private_key(blob).get("owner")
    return int(owner) if owner is not None else None


def public_key_fingerprint(public_key_pem: bytes) -> str:
    """First 128 bits of SHA-256 over the SubjectPublicKeyInfo DER, grouped.

    The browser computes the same value from the key it actually wraps to, so
    two people can compare it out of band before trusting a share.
    """
    try:
        key = serialization.load_pem_public_key(public_key_pem)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError("RSA public key could not be parsed.") from exc
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(der).hexdigest()[:32]
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


def canonical_json(value: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8: the bytes every AAD here is built from.

    ``JSON.stringify`` in a browser produces identical bytes for the same
    sorted object, which is what lets the browser and server share envelopes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _private_key_aad(wrapped: Mapping[str, Any]) -> bytes:
    header = {key: wrapped[key] for key in ("format", "version", "owner", "kdf") if key in wrapped}
    return PRIVATE_KEY_AAD_PREFIX + canonical_json(header)


def _parse_private_key(blob: Any) -> dict[str, Any]:
    """Bound and type-check a sealed private key file before any field is used."""
    if not isinstance(blob, bytes) or len(blob) > MAX_PRIVATE_KEY_BYTES:
        raise CryptoError("Private key file is not valid.")
    try:
        wrapped = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CryptoError("Private key file is not valid.") from exc
    required = PRIVATE_KEY_FIELDS - {"owner"}
    if not isinstance(wrapped, dict) or not required <= set(wrapped) <= PRIVATE_KEY_FIELDS:
        raise CryptoError("Private key file has an unexpected structure.")
    version = wrapped["version"]
    if wrapped["format"] != PRIVATE_KEY_FORMAT or isinstance(version, bool) or version != 1:
        raise CryptoError("Private key file format is not supported.")
    if "owner" in wrapped:
        _check_key_owner(wrapped["owner"])
    kdf = wrapped["kdf"]
    if not isinstance(kdf, dict) or set(kdf) != PRIVATE_KEY_KDF_FIELDS or kdf["type"] != "scrypt":
        raise CryptoError("Private key file KDF is not supported.")
    if any(isinstance(kdf[k], bool) or not isinstance(kdf[k], int) for k in ("n", "r", "p")):
        raise CryptoError("Scrypt parameters must be integers.")
    _validate_scrypt_parameters(n=kdf["n"], r=kdf["r"], p=kdf["p"])
    if len(_b64decode(kdf["salt"])) != SCRYPT_SALT_BYTES:
        raise CryptoError("Scrypt salt has an invalid length.")
    if len(_b64decode(wrapped["nonce"])) != GCM_NONCE_BYTES:
        raise CryptoError("Private key nonce has an invalid length.")
    if len(_b64decode(wrapped["ciphertext"])) <= GCM_TAG_BYTES:
        raise CryptoError("Private key ciphertext is truncated.")
    return wrapped


def _check_key_owner(owner: Any) -> None:
    if isinstance(owner, bool) or not isinstance(owner, int) or not 1 <= owner < 2**31:
        raise CryptoError("Private key owner is invalid.")


def new_asset_id() -> str:
    """Random identifier sealed into every version 3 and 4 envelope."""
    return uuid4().hex


def derive_v4_keys(data_key: bytes, nonce: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """The version 4 image key and key commitment for one envelope.

    Both come from the 32-byte data key through HKDF-SHA256. The commitment
    also binds the nonce and the AAD (the sealed context), so a key, nonce, or
    context that differs from the one sealed cannot reproduce it.
    """
    if not isinstance(data_key, bytes) or len(data_key) != AES_KEY_BYTES:
        raise CryptoError("A version 4 data key must be 32 bytes.")
    image_key = _hkdf_sha256(data_key, V4_IMAGE_KEY_INFO)
    commitment = _hkdf_sha256(data_key, V4_COMMITMENT_INFO + nonce + hashlib.sha256(aad).digest())
    return image_key, commitment


def is_key_committing(metadata: Any) -> bool:
    """True when an envelope commits to its key (version 4)."""
    return validate_envelope(metadata) == ENVELOPE_V4


def encrypt_image_bytes(
    image_bytes: bytes,
    algorithm: str,
    *,
    passphrase: str | None = None,
    public_key_pem: bytes | None = None,
    context: Mapping[str, Any] | None = None,
    version: int = CURRENT_ENVELOPE_VERSION,
) -> EncryptionResult:
    """Encrypt into a sealed-context envelope whose AAD is the ``context``.

    ``context`` may carry ``asset``, ``owner``, ``filename``, ``mime``,
    ``format``, ``width``, ``height`` and ``source``. ``algorithm`` and ``wrap``
    are always filled in here, and ``asset`` defaults to a fresh random id.
    ``version`` is 4 (key-committing) unless a caller needs a version 3
    envelope, which only tests of the legacy path do.
    """
    if isinstance(version, bool) or version not in SEALED_CONTEXT_VERSIONS:
        raise CryptoError(f"Cannot write encrypted image envelope version {version}.")
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise CryptoError(f"Unsupported algorithm: {algorithm}")
    if not image_bytes:
        raise CryptoError("Image bytes cannot be empty.")

    sealed = dict(context or {})
    sealed.setdefault("asset", new_asset_id())
    sealed["algorithm"] = algorithm
    sealed["wrap"] = WRAP_SCRYPT if algorithm == AES_GCM_PASSPHRASE else WRAP_RSA
    _validate_context(sealed, algorithm=algorithm)

    data_key = os.urandom(AES_KEY_BYTES)
    image_nonce = os.urandom(GCM_NONCE_BYTES)
    key_wrap: dict[str, Any]
    if algorithm == AES_GCM_PASSPHRASE:
        key_wrap = _wrap_key_with_passphrase(data_key, passphrase)
    else:
        key_wrap = _wrap_key_with_rsa(data_key, public_key_pem)
    aad = context_aad(sealed, version=version)
    image_key = data_key
    commitment: bytes | None = None
    if version == ENVELOPE_V4:
        image_key, commitment = derive_v4_keys(data_key, image_nonce, aad)
    ciphertext = AESGCM(image_key).encrypt(image_nonce, image_bytes, aad)

    metadata: dict[str, Any] = {
        "version": version,
        "algorithm": algorithm,
        "image_nonce": _b64encode(image_nonce),
        "key_wrap": key_wrap,
        "context": sealed,
    }
    if commitment is not None:
        metadata["key_commitment"] = _b64encode(commitment)
    return EncryptionResult(ciphertext=ciphertext, metadata=metadata)


def decrypt_image_bytes(
    ciphertext: bytes,
    metadata: dict[str, Any],
    *,
    passphrase: str | None = None,
    private_key_pem: bytes | None = None,
    private_key_passphrase: str | None = None,
    aad: bytes | None = None,
) -> bytes:
    """Decrypt an envelope of any supported version.

    The AAD is rebuilt from the envelope itself. ``aad`` is only for version 1
    callers that know the context out of band; for versions 3 and 4 the sealed
    context is authoritative and a conflicting ``aad`` is refused. A version 4
    envelope is opened only by the data key its commitment names: any other key
    is refused before AES-GCM runs.
    """
    version = validate_envelope(metadata)
    derived = aad_from_metadata(metadata)
    if aad is None or aad == derived:
        effective_aad = derived
    elif version == ENVELOPE_V1:
        effective_aad = aad
    else:
        raise CryptoError("Supplied AAD conflicts with the sealed envelope context.")
    if not isinstance(ciphertext, bytes) or len(ciphertext) < GCM_TAG_BYTES:
        raise CryptoError("Encrypted image ciphertext is truncated.")
    recorded = metadata.get("ciphertext_sha256")
    if recorded is not None and not hmac.compare_digest(
        str(recorded), hashlib.sha256(ciphertext).hexdigest()
    ):
        raise CryptoError("Ciphertext integrity check failed.")

    data_key = unwrap_data_key(
        metadata["key_wrap"],
        passphrase=passphrase,
        private_key_pem=private_key_pem,
        private_key_passphrase=private_key_passphrase,
    )

    nonce = _b64decode(metadata["image_nonce"])
    image_key = data_key
    if version == ENVELOPE_V4:
        image_key, commitment = derive_v4_keys(data_key, nonce, effective_aad)
        if not hmac.compare_digest(commitment, _b64decode(metadata["key_commitment"])):
            raise CryptoError("This key does not match the image's key commitment.")
    try:
        return AESGCM(image_key).decrypt(nonce, ciphertext, effective_aad)
    except InvalidTag as exc:
        raise CryptoError(
            "Decryption failed. The key, passphrase, or ciphertext is invalid."
        ) from exc


def validate_envelope(metadata: Any) -> int:
    """Check every envelope field's type and size before anything uses it.

    Returns the envelope version. Raises ``CryptoError`` for anything malformed,
    so hostile ``.ies`` files and backups fail cleanly instead of crashing.
    """
    if not isinstance(metadata, dict):
        raise CryptoError("Encrypted image metadata must be an object.")
    version = metadata.get("version", ENVELOPE_V1)
    if isinstance(version, bool) or not isinstance(version, int):
        raise CryptoError("Encrypted image metadata version is invalid.")
    if version not in SUPPORTED_ENVELOPE_VERSIONS:
        raise CryptoError(f"Unsupported encrypted image envelope version: {version}")
    algorithm = metadata.get("algorithm")
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise CryptoError("Encrypted image algorithm is not supported.")
    if len(_b64decode(metadata.get("image_nonce"))) != GCM_NONCE_BYTES:
        raise CryptoError("Encrypted image nonce has an invalid length.")
    key_wrap = metadata.get("key_wrap")
    if not isinstance(key_wrap, dict) or key_wrap.get("type") not in WRAP_TYPES:
        raise CryptoError("Encrypted image key wrapping metadata is invalid.")
    if version in SEALED_CONTEXT_VERSIONS:
        allowed = V4_ENVELOPE_KEYS if version == ENVELOPE_V4 else V3_ENVELOPE_KEYS
        if not set(metadata) <= allowed:
            raise CryptoError("Encrypted image metadata has unexpected fields.")
        if version == ENVELOPE_V4:
            if "key_commitment" not in metadata:
                raise CryptoError("A version 4 envelope must carry a key commitment.")
            if len(_b64decode(metadata["key_commitment"])) != KEY_COMMITMENT_BYTES:
                raise CryptoError("Encrypted image key commitment has an invalid length.")
        if set(key_wrap) != WRAP_KEYS[key_wrap["type"]]:
            raise CryptoError("Encrypted image key wrapping metadata has unexpected fields.")
        recorded = metadata.get("ciphertext_sha256")
        if recorded is not None and (
            not isinstance(recorded, str) or not _SHA256_HEX.fullmatch(recorded)
        ):
            raise CryptoError("Encrypted image ciphertext digest is malformed.")
        _validate_context(metadata.get("context"), algorithm=algorithm)
    else:
        legacy = metadata.get("aad")
        if legacy is not None and not isinstance(legacy, dict):
            raise CryptoError("Encrypted image context is invalid.")
    return int(version)


def context_aad(context: Mapping[str, Any], *, version: int = ENVELOPE_V3) -> bytes:
    """Canonical AAD bytes for a version 3 or 4 context.

    Sorted keys, no whitespace, UTF-8 (not ASCII-escaped), so a browser's
    ``JSON.stringify`` over the same sorted object produces identical bytes.
    Each version has its own prefix, so a context sealed under one version is
    never valid AAD for the other.
    """
    prefix = _CONTEXT_AAD_PREFIXES.get(version)
    if prefix is None:
        raise CryptoError(f"Envelope version {version} has no sealed context.")
    return prefix + canonical_json(dict(context))


def _hkdf_sha256(key: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=V4_HKDF_SALT, info=info).derive(key)


def _validate_context(context: Any, *, algorithm: str) -> None:
    if not isinstance(context, dict):
        raise CryptoError("Encrypted image context is missing.")
    allowed = {
        "asset",
        "algorithm",
        "wrap",
        "owner",
        "filename",
        "mime",
        "format",
        "width",
        "height",
        "source",
    }
    if not set(context) <= allowed:
        raise CryptoError("Encrypted image context has unexpected fields.")
    if not isinstance(context.get("asset"), str) or not _ASSET_ID.fullmatch(context["asset"]):
        raise CryptoError("Encrypted image context has an invalid asset id.")
    if context.get("algorithm") != algorithm:
        raise CryptoError("Encrypted image context does not match its algorithm.")
    if context.get("wrap") not in WRAP_TYPES:
        raise CryptoError("Encrypted image context has an invalid wrap type.")
    for key in ("owner", "width", "height"):
        if key in context:
            value = context[key]
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value < 2**31:
                raise CryptoError(f"Encrypted image context has an invalid {key}.")
    for key, limit in (("filename", 255), ("mime", 100), ("format", 16)):
        if key in context and (not isinstance(context[key], str) or len(context[key]) > limit):
            raise CryptoError(f"Encrypted image context has an invalid {key}.")
    if "source" in context and context["source"] not in CONTEXT_SOURCES:
        raise CryptoError("Encrypted image context has an invalid source.")
    if len(context_aad(context)) > MAX_CONTEXT_BYTES:
        raise CryptoError("Encrypted image context is too large.")


def unwrap_data_key(
    key_wrap: dict[str, Any],
    *,
    passphrase: str | None = None,
    private_key_pem: bytes | None = None,
    private_key_passphrase: str | None = None,
) -> bytes:
    """Recover the AES data key from passphrase or RSA wrapping metadata."""
    if not isinstance(key_wrap, dict):
        raise CryptoError("Unsupported key wrapping metadata.")
    wrap_type = key_wrap.get("type")
    if wrap_type == WRAP_SCRYPT:
        return _unwrap_key_with_passphrase(key_wrap, passphrase)
    if wrap_type == WRAP_RSA:
        return _unwrap_key_with_rsa(key_wrap, private_key_pem, private_key_passphrase)
    raise CryptoError("Unsupported key wrapping metadata.")


def validate_key_wrap(key_wrap: Any, *, min_scrypt_n: int | None = None) -> str:
    """Check a key wrap's structure and lengths without unwrapping it.

    For wraps made in a browser, which the server stores but can never open.
    Returns the wrap type. ``min_scrypt_n`` defaults to the cost written today
    (``SCRYPT_N``), so a new passphrase wrap cannot be weaker than the server's
    own; pass ``MIN_SCRYPT_N`` for wraps of high-entropy secrets such as link
    keys.
    """
    if not isinstance(key_wrap, dict) or key_wrap.get("type") not in WRAP_TYPES:
        raise CryptoError("Encrypted image key wrapping metadata is invalid.")
    wrap_type = str(key_wrap["type"])
    if set(key_wrap) != WRAP_KEYS[wrap_type]:
        raise CryptoError("Encrypted image key wrapping metadata has unexpected fields.")
    if wrap_type == WRAP_RSA:
        if len(_b64decode(key_wrap["wrapped_key"])) != RSA_WRAPPED_KEY_BYTES:
            raise CryptoError("Wrapped data key has an invalid length.")
        return wrap_type
    n, r, p = key_wrap["n"], key_wrap["r"], key_wrap["p"]
    if any(isinstance(value, bool) or not isinstance(value, int) for value in (n, r, p)):
        raise CryptoError("Scrypt parameters must be integers.")
    _validate_scrypt_parameters(n=n, r=r, p=p)
    if n < (SCRYPT_N if min_scrypt_n is None else min_scrypt_n):
        raise CryptoError("Scrypt work factor is below this vault's cost for new wraps.")
    if len(_b64decode(key_wrap["salt"])) != SCRYPT_SALT_BYTES:
        raise CryptoError("Scrypt salt has an invalid length.")
    if len(_b64decode(key_wrap["nonce"])) != GCM_NONCE_BYTES:
        raise CryptoError("Wrapping nonce has an invalid length.")
    if len(_b64decode(key_wrap["wrapped_key"])) != AES_KEY_BYTES + GCM_TAG_BYTES:
        raise CryptoError("Wrapped data key has an invalid length.")
    return wrap_type


def wrap_data_key_rsa(data_key: bytes, public_key_pem: bytes) -> dict[str, str]:
    """Re-wrap an existing AES data key with a recipient's RSA public key."""
    if len(data_key) != AES_KEY_BYTES:
        raise CryptoError("Refusing to wrap a data key of unexpected length.")
    return _wrap_key_with_rsa(data_key, public_key_pem)


def wrap_data_key_passphrase(data_key: bytes, passphrase: str) -> dict[str, str | int]:
    """Re-wrap an existing AES data key with a new Scrypt+AES passphrase."""
    if len(data_key) != AES_KEY_BYTES:
        raise CryptoError("Refusing to wrap a data key of unexpected length.")
    return _wrap_key_with_passphrase(data_key, passphrase)


def _ies_metadata(metadata: dict[str, Any]) -> bytes:
    return json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")


def pack_ies(ciphertext: bytes, metadata: dict[str, Any]) -> bytes:
    """Pack ciphertext and wrap metadata into a portable .ies vault file."""
    raw_meta = _ies_metadata(metadata)
    return IES_MAGIC + struct.pack(">I", len(raw_meta)) + raw_meta + ciphertext


def ies_file_size(ciphertext_length: int, metadata: dict[str, Any]) -> int:
    """The size of ``pack_ies`` for a ciphertext of this length, without the bytes."""
    return len(IES_MAGIC) + 4 + len(_ies_metadata(metadata)) + ciphertext_length


def unpack_ies(blob: bytes) -> tuple[bytes, dict[str, Any]]:
    """Split a portable .ies vault file into ciphertext and metadata."""
    if len(blob) < 8 or blob[:4] != IES_MAGIC:
        raise CryptoError("Not a valid IES vault file.")
    meta_len = struct.unpack(">I", blob[4:8])[0]
    start = 8
    end = start + meta_len
    if meta_len > MAX_METADATA_BYTES:
        raise CryptoError("IES vault file metadata is too large.")
    if meta_len < 2 or end > len(blob):
        raise CryptoError("IES vault file metadata is truncated.")
    try:
        metadata = json.loads(blob[start:end].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        # RecursionError: nesting deep enough to exhaust the decoder.
        raise CryptoError("IES vault file metadata is invalid.") from exc
    if not isinstance(metadata, dict):
        raise CryptoError("IES vault file metadata is invalid.")
    return blob[end:], metadata


def cli_aad(filename: str) -> bytes:
    return f"cli|filename={filename}".encode()


def web_aad(user_id: int, original_filename: str, mime_type: str) -> bytes:
    return f"user={user_id}|filename={original_filename}|mime={mime_type}".encode()


def aad_from_metadata(metadata: dict[str, Any]) -> bytes:
    """Rebuild the AAD an envelope was sealed with from the envelope itself.

    Versions 3 and 4 seal the canonical ``context`` under their own prefix.
    Version 1 web uploads recorded ``user_id``/``original_filename``/``mime_type``
    under ``aad``; version 1 CLI encryptions recorded ``source="cli"`` and
    ``filename``. Any other version 1 envelope was sealed without associated data.
    """
    version = validate_envelope(metadata)
    if version in SEALED_CONTEXT_VERSIONS:
        return context_aad(metadata["context"], version=version)
    context = metadata.get("aad")
    if not isinstance(context, dict):
        return b""
    if context.get("source") == "cli":
        return cli_aad(str(context.get("filename", "")))
    if "user_id" in context:
        try:
            user_id = int(context["user_id"])
        except (TypeError, ValueError) as exc:
            raise CryptoError("Encrypted image context is invalid.") from exc
        return web_aad(
            user_id,
            str(context.get("original_filename", "")),
            str(context.get("mime_type", "")),
        )
    return b""


def _wrap_key_with_passphrase(data_key: bytes, passphrase: str | None) -> dict[str, str | int]:
    if not passphrase:
        raise CryptoError("AES-GCM mode requires a passphrase.")

    salt = os.urandom(SCRYPT_SALT_BYTES)
    # Resolve the cost once and use the same values for the derivation and the
    # metadata. They used to be supplied twice — implicitly through
    # _derive_passphrase_key's default arguments, which are bound at import, and
    # explicitly in the dict below — so the recorded cost could drift from the
    # cost actually spent.
    n, r, p = SCRYPT_N, SCRYPT_R, SCRYPT_P
    wrapping_key = _derive_passphrase_key(passphrase, salt, n=n, r=r, p=p)
    wrapping_nonce = os.urandom(GCM_NONCE_BYTES)
    wrapped_key = AESGCM(wrapping_key).encrypt(wrapping_nonce, data_key, b"image-data-key")

    return {
        "type": WRAP_SCRYPT,
        "salt": _b64encode(salt),
        "nonce": _b64encode(wrapping_nonce),
        "wrapped_key": _b64encode(wrapped_key),
        "n": n,
        "r": r,
        "p": p,
    }


def _unwrap_key_with_passphrase(key_wrap: dict[str, Any], passphrase: str | None) -> bytes:
    if not passphrase:
        raise CryptoError("A passphrase is required for AES-GCM decryption.")
    if key_wrap.get("type") != WRAP_SCRYPT:
        raise CryptoError("Unsupported AES key wrapping metadata.")

    try:
        salt = _b64decode(key_wrap["salt"])
        nonce = _b64decode(key_wrap["nonce"])
        wrapped_key = _b64decode(key_wrap["wrapped_key"])
    except KeyError as exc:
        raise CryptoError("AES key wrapping metadata is incomplete.") from exc

    n = key_wrap.get("n", LEGACY_SCRYPT_N)
    r = key_wrap.get("r", SCRYPT_R)
    p = key_wrap.get("p", SCRYPT_P)
    if any(isinstance(value, bool) or not isinstance(value, int) for value in (n, r, p)):
        raise CryptoError("Scrypt parameters must be integers.")

    if len(salt) != SCRYPT_SALT_BYTES:
        raise CryptoError("Scrypt salt has an invalid length.")
    if len(nonce) != GCM_NONCE_BYTES:
        raise CryptoError("Wrapping nonce has an invalid length.")
    if len(wrapped_key) != AES_KEY_BYTES + GCM_TAG_BYTES:
        raise CryptoError("Wrapped data key has an invalid length.")

    wrapping_key = _derive_passphrase_key(passphrase, salt, n=n, r=r, p=p)
    try:
        return AESGCM(wrapping_key).decrypt(nonce, wrapped_key, b"image-data-key")
    except InvalidTag as exc:
        raise CryptoError("Passphrase did not unlock this image.") from exc


def _wrap_key_with_rsa(data_key: bytes, public_key_pem: bytes | None) -> dict[str, str]:
    if not public_key_pem:
        raise CryptoError("RSA hybrid mode requires a public key.")

    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CryptoError("RSA public key could not be parsed.") from exc
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise CryptoError("RSA hybrid mode requires an RSA public key.")
    wrapped_key = public_key.encrypt(
        data_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "type": WRAP_RSA,
        "wrapped_key": _b64encode(wrapped_key),
    }


def _unwrap_key_with_rsa(
    key_wrap: dict[str, Any],
    private_key_pem: bytes | None,
    private_key_passphrase: str | None,
) -> bytes:
    if not private_key_pem:
        raise CryptoError("RSA hybrid decryption requires a private key.")
    if not private_key_passphrase:
        raise CryptoError("RSA hybrid decryption requires the private key passphrase.")
    if key_wrap.get("type") != WRAP_RSA:
        raise CryptoError("Unsupported RSA key wrapping metadata.")

    try:
        wrapped_key = _b64decode(key_wrap["wrapped_key"])
    except KeyError as exc:
        raise CryptoError("RSA key wrapping metadata is incomplete.") from exc
    # Accepts the Scrypt-sealed format and legacy PEM alike.
    private_key = load_private_key(private_key_pem, private_key_passphrase)
    try:
        return private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise CryptoError("RSA key unwrap failed.") from exc


def _derive_passphrase_key(
    passphrase: str,
    salt: bytes,
    *,
    n: int,
    r: int,
    p: int,
    label: str = "AES-GCM passphrase",
) -> bytes:
    _validate_scrypt_parameters(n=n, r=r, p=p)
    kdf = Scrypt(salt=salt, length=AES_KEY_BYTES, n=n, r=r, p=p)
    return kdf.derive(_passphrase_bytes(passphrase, label=label))


def _validate_scrypt_parameters(*, n: int, r: int, p: int) -> None:
    """Reject Scrypt costs outside the range this vault is willing to spend.

    ``n`` must stay a power of two at or above ``MIN_SCRYPT_N``, so a hostile
    blob can neither weaken the KDF below the supported baseline nor push it into
    an allocation large enough to take the process down. The floor sits below
    the cost written today so the default can rise without stranding old files.
    """
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_WORK_FACTOR or n & (n - 1):
        raise CryptoError("Scrypt work factor is outside the supported range.")
    if not 1 <= r <= 32 or not 1 <= p <= 16:
        raise CryptoError("Scrypt parameters are outside the supported range.")
    if 128 * n * r > MAX_SCRYPT_MEMORY_BYTES:
        raise CryptoError("Scrypt parameters require too much memory.")
    if n * r * p > MAX_SCRYPT_WORK_FACTOR * SCRYPT_R:
        raise CryptoError("Scrypt parameters require too much work.")


def _passphrase_bytes(passphrase: str | None, *, label: str) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise CryptoError(f"{label} is required.")
    encoded = passphrase.encode("utf-8")
    if len(encoded) > MAX_PASSPHRASE_BYTES:
        raise CryptoError(f"{label} is too long.")
    return encoded


def _b64encode(value: bytes) -> str:
    return b64encode(value).decode("ascii")


def _b64decode(value: Any) -> bytes:
    if not isinstance(value, str):
        raise CryptoError("Encrypted image metadata field must be base64 text.")
    try:
        decoded = b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise CryptoError("Encrypted image metadata field is not valid base64.") from exc
    # Reject non-canonical encodings (stray bits in the final character), so no
    # two distinct strings decode to the same bytes.
    if b64encode(decoded).decode("ascii") != value:
        raise CryptoError("Encrypted image metadata field is not canonical base64.")
    return decoded
