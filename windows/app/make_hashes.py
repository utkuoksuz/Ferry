"""Generate expected runtime digests after the vendor files pass SHA256SUMS."""
from hashlib import sha256
from pathlib import Path

files = (
    ("dll", "vendor/WinDivert.dll"),
    ("driver", "vendor/WinDivert64.sys"),
    ("license", "../LICENSE"),
    ("notice", "../NOTICE"),
    ("divert_license", "vendor/LICENSE"),
    ("divert_source", "vendor/WinDivert-source.zip"),
)

for symbol, filename in files:
    digest = sha256(Path(filename).read_bytes()).digest()
    octets = ", ".join(f"0x{value:02x}" for value in digest)
    print(f"static const unsigned char hash_{symbol}[32] = {{ {octets} }};")
