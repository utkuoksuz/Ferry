"""Emit the expected hash of the protected runtime embedded in the package."""
from hashlib import sha256
from pathlib import Path
from sys import argv

digest = sha256(Path(argv[1]).read_bytes()).digest()
octets = ", ".join(f"0x{value:02x}" for value in digest)
print(f"static const unsigned char package_sha256[32] = {{ {octets} }};")
