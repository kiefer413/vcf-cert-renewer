"""Public X.509 history in the persistent output directory."""
import logging
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

LIMIT = 256 * 1024
MAX_SOURCES = 20000
SUFFIXES = {".crt", ".cer", ".pem", ".issuer", ".der"}
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----")
FP = re.compile(r"[0-9a-f]{64}")
LOG = logging.getLogger(__name__)


def fingerprint(certificate):
    return certificate.fingerprint(hashes.SHA256()).hex()


def certificates(raw):
    """Parse only certificate blocks. Mixed input never makes it to disk."""
    if len(raw) > LIMIT:
        raise ValueError("CERTIFICATE_SOURCE_TOO_LARGE")
    blocks = PEM.findall(raw)
    if blocks:
        return [x509.load_pem_x509_certificate(block) for block in blocks]
    if raw.startswith(b"\x30"):
        return [x509.load_der_x509_certificate(raw)]
    raise ValueError("NO_PUBLIC_CERTIFICATE")


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("NOT_REGULAR_FILE")
        return stream.read(LIMIT + 1)


def load(output, fp):
    if not FP.fullmatch(fp):
        raise ValueError("INVALID_CERTIFICATE_FINGERPRINT")
    directory = output / ".certificate-archive"
    if directory.is_symlink():
        raise ValueError("INVALID_ARCHIVE_DIRECTORY")
    raw = read_file(directory / (fp + ".pem"))
    found = certificates(raw)
    if (len(found) != 1 or fingerprint(found[0]) != fp
            or raw != found[0].public_bytes(serialization.Encoding.PEM)):
        raise ValueError("ARCHIVE_FINGERPRINT_OR_FORMAT_MISMATCH")
    return found[0]


def save(output, certificate):
    fp = fingerprint(certificate)
    directory = output / ".certificate-archive"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink():
        raise ValueError("INVALID_ARCHIVE_DIRECTORY")
    try:
        load(output, fp)
        return fp
    except FileNotFoundError:
        pass
    with tempfile.NamedTemporaryFile(dir=directory, prefix=".public-", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(certificate.public_bytes(serialization.Encoding.PEM))
            stream.flush()
            os.fsync(stream.fileno())
            try:
                os.link(temporary, directory / (fp + ".pem"))
            except FileExistsError:
                load(output, fp)
            fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temporary.unlink(missing_ok=True)
    return fp


def public_name(path):
    return (path.suffix.lower() in SUFFIXES
            and not re.search(r"(^|[._-])(key|csr|privkey|private)([._-]|$)", path.name, re.I))


def existing_directories(output):
    return [output, *output.glob("acme/*/certificates"), *output.glob("lego*/certificates")]


def discover(output, *, existing=False, directories=(), backups=()):
    """Scan selected flat directories and stream explicitly selected tar files."""
    result = {}
    rejected = 0

    def add(raw):
        nonlocal rejected
        try:
            for cert in certificates(raw):
                result.setdefault(fingerprint(cert), cert)
        except ValueError:
            rejected += 1

    dirs = list(directories) + (existing_directories(output) if existing else [])
    for directory in dict.fromkeys(dirs):
        if not directory.is_dir() or directory.is_symlink():
            continue
        for index, path in enumerate(sorted(directory.iterdir())):
            if index >= MAX_SOURCES:
                raise ValueError("TOO_MANY_CERTIFICATE_SOURCES")
            if public_name(path) and not path.is_symlink() and path.is_file():
                add(read_file(path))

    for backup in backups:
        if backup.is_symlink() or not backup.is_file():
            raise ValueError("INVALID_BACKUP_FILE")
        with tarfile.open(backup, "r|*") as archive:
            for index, member in enumerate(archive):
                if index >= MAX_SOURCES:
                    raise ValueError("TOO_MANY_BACKUP_MEMBERS")
                path = PurePosixPath(member.name)
                if (not member.isfile() or path.is_absolute() or ".." in path.parts
                        or not public_name(path) or not 0 < member.size <= LIMIT):
                    continue
                with archive.extractfile(member) as stream:
                    add(stream.read(LIMIT + 1))
    return result, rejected


def archive_files(output, paths):
    """Best-effort lifecycle hook. Archive faults do not change renewal behavior."""
    for path in paths:
        try:
            for cert in certificates(read_file(path)):
                save(output, cert)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            LOG.warning("CERTIFICATE_ARCHIVE_WRITE_FAILED")
