import hashlib
from dataclasses import dataclass
from pathlib import Path

# Local known-malicious / test signature hash database
KNOWN_BAD_SHA256: dict[str, dict[str, str]] = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "family": "EICAR-Test-File",
        "severity": "CRITICAL",
        "description": "Official EICAR Standard Anti-Virus Test File (SHA-256 match).",
    },
    # EICAR with trailing newline
    "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267": {
        "family": "EICAR-Test-File",
        "severity": "CRITICAL",
        "description": "Official EICAR Standard Anti-Virus Test File with newline (SHA-256 match).",
    },
}

KNOWN_BAD_MD5: dict[str, dict[str, str]] = {
    "44d88612fea8a8f36de82e1278abb02f": {
        "family": "EICAR-Test-File",
        "severity": "CRITICAL",
        "description": "Official EICAR Standard Anti-Virus Test File (MD5 match).",
    },
}


@dataclass
class HashResult:
    sha256: str
    md5: str
    matched: bool
    match_family: str | None = None
    match_severity: str | None = None
    match_description: str | None = None


def compute_hashes(file_path: Path | None = None, data: bytes | None = None) -> HashResult:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    if data is not None:
        sha256.update(data)
        md5.update(data)
    elif file_path is not None:
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                sha256.update(chunk)
                md5.update(chunk)
    else:
        raise ValueError("Either file_path or data must be provided.")

    s_hex = sha256.hexdigest()
    m_hex = md5.hexdigest()

    if s_hex in KNOWN_BAD_SHA256:
        info = KNOWN_BAD_SHA256[s_hex]
        return HashResult(
            sha256=s_hex,
            md5=m_hex,
            matched=True,
            match_family=info["family"],
            match_severity=info["severity"],
            match_description=info["description"],
        )

    if m_hex in KNOWN_BAD_MD5:
        info = KNOWN_BAD_MD5[m_hex]
        return HashResult(
            sha256=s_hex,
            md5=m_hex,
            matched=True,
            match_family=info["family"],
            match_severity=info["severity"],
            match_description=info["description"],
        )

    return HashResult(sha256=s_hex, md5=m_hex, matched=False)
