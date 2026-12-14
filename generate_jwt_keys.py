
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


# Generate a 3072-bit RSA key pair.
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=3072,
)

# Export private key.
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
)

# Export public key.
public_pem = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
)

# Store outside your source-code files.
key_directory = Path("secrets")
key_directory.mkdir(exist_ok=True)

(key_directory / "jwt_private.pem").write_bytes(private_pem)
(key_directory / "jwt_public.pem").write_bytes(public_pem)

print("JWT key pair generated successfully.")
print("Private key: secrets/jwt_private.pem")
print("Public key: secrets/jwt_public.pem")
