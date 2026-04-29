"""
TALOS Cryptographic Operations
All operations use OpenSSL-backed primitives via the cryptography library.
"""
import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hmac as crypto_hmac


def generate_keypair():
    """Generate ECDH/ECDSA P-256 key pair."""
    sk = ec.generate_private_key(ec.SECP256R1())
    return sk, sk.public_key()


def serialize_public_key(pk):
    return pk.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)


def sign_data(sk, data):
    """ECDSA-SHA256 signature (certificate simulation)."""
    return sk.sign(data, ec.ECDSA(hashes.SHA256()))


def verify_signature(pk, data, signature):
    """Verify ECDSA-SHA256 signature."""
    pk.verify(signature, data, ec.ECDSA(hashes.SHA256()))


def ecdh_derive_key(my_sk, peer_pk):
    """ECDH + HKDF-SHA256 → 256-bit symmetric key."""
    shared = my_sk.exchange(ec.ECDH(), peer_pk)
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=None, info=b'talos-migration-v1').derive(shared)


def seal(key, plaintext):
    """AES-256-GCM encrypt (simulates TEE sealing)."""
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ct


def unseal(key, blob):
    """AES-256-GCM decrypt (simulates TEE unsealing)."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


def hmac_sha256(key, data):
    """Compute HMAC-SHA256."""
    h = crypto_hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def verify_hmac(key, data, tag):
    """Verify HMAC-SHA256."""
    h = crypto_hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    h.verify(tag)


def sha256(data):
    """SHA-256 hash."""
    d = hashes.Hash(hashes.SHA256())
    d.update(data)
    return d.finalize()


def seal_chunked(key, plaintext, chunk_size=64 * 1024 * 1024):
    """AES-256-GCM encrypt large data in chunks. Returns list of (nonce, ct)."""
    chunks = []
    offset = 0
    idx = 0
    while offset < len(plaintext):
        end = min(offset + chunk_size, len(plaintext))
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext[offset:end], idx.to_bytes(4, 'big'))
        chunks.append(nonce + ct)
        offset = end
        idx += 1
    return chunks


def unseal_chunked(key, chunks):
    """AES-256-GCM decrypt chunked data. Returns total plaintext bytes."""
    total = 0
    for idx, blob in enumerate(chunks):
        pt = AESGCM(key).decrypt(blob[:12], blob[12:], idx.to_bytes(4, 'big'))
        total += len(pt)
    return total


def hmac_sha256_chunked(key, data, chunk_size=64 * 1024 * 1024):
    """HMAC-SHA256 over large data, processed in chunks."""
    h = crypto_hmac.HMAC(key, hashes.SHA256())
    offset = 0
    while offset < len(data):
        end = min(offset + chunk_size, len(data))
        h.update(data[offset:end])
        offset = end
    return h.finalize()
