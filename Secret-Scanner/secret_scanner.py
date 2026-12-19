"""Local, read-only scanner for potentially hardcoded credentials."""
import argparse
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import re
import sys

LOGGER = logging.getLogger("secret_scanner")
MAX_BYTES = 5 * 1024 * 1024
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".idea"}
PLACEHOLDERS = {
    "password", "changeme", "change_me", "placeholder", "example",
    "your_password", "your_api_key", "your_token", "your_client_secret",
    "replace_me", "not_set", "none", "null", "undefined",
}


def assignment_pattern(labels, minimum):
    """Recognize literal values after an exact credential field name."""
    value = r"""[A-Za-z0-9!@#$%^&*_.+:/=~-]"""
    return re.compile(
        rf"""(?i)(?<![\w-])(?:{labels})(?![\w-])["']?\s*[:=]\s*"""
        rf'''(?:"(?P<double>[^"\r\n]{{{minimum},512}})"|'''
        rf"""'(?P<single>[^'\r\n]{{{minimum},512}})'|"""
        rf"""(?P<bare>{value}{{{minimum},512}})(?!{value}|\s*[\(\[]))"""
    )


# Provider-specific formats are based on the regextokens reference catalog.
# They are checked first so an overlapping generic assignment is not duplicated.
PATTERNS = [
    ("GitHub classic token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b")),
    ("GitLab access token", re.compile(r"(?<![\w-])glpat-[A-Za-z0-9_-]{20}(?![\w-])")),
    ("JWT token", re.compile(r"(?<![\w-])eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![\w-])")),
    ("Private key header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("Hardcoded password", assignment_pattern(r"(?:db[_-]?)?password|passwd|pwd", 6)),
    ("Generic API key", assignment_pattern(r"api[_-]?key", 12)),
    ("Generic access token", assignment_pattern(r"(?:access[_-]?|auth[_-]?|refresh[_-]?)?token", 12)),
    ("Client secret", assignment_pattern(r"client[_-]?secret|secret[_-]?key", 12)),
]


@dataclass(frozen=True)
class Finding:
    filename: str
    line: int
    kind: str
    match: str


@dataclass
class ScanStats:
    scanned: int = 0
    skipped: int = 0
    errors: int = 0


def is_placeholder(value):
    """Ignore common placeholders and obvious runtime substitutions."""
    return (
        value.lower() in PLACEHOLDERS
        or value.startswith(("$", "<", "{{"))
        or bool(re.fullmatch(r"[xX*]+", value))
    )


def scan_line(line, filename, line_number):
    """Return unique potential secrets on a single line."""
    findings = []
    ranges = []
    for kind, pattern in PATTERNS:
        for match in pattern.finditer(line):
            # Generic assignment rules capture only the credential value.
            group = next((name for name, val in match.groupdict().items() if val), None)
            value = match.group(group) if group else match.group()
            if is_placeholder(value):
                continue
            start, end = match.span(group) if group else match.span()
            if any(start < previous_end and end > previous_start
                   for previous_start, previous_end in ranges):
                continue
            ranges.append((start, end))
            findings.append((start, Finding(filename, line_number, kind, value)))
    return [finding for _, finding in sorted(findings, key=lambda item: item[0])]


def collect_files(path, stats):
    """Yield regular files in a predictable order without following symlinks."""
    if path.is_file():
        yield path
        return

    def walk_error(error):
        stats.errors += 1
        LOGGER.error("Directory could not be read: %s", error)

    for root, dirs, filenames in os.walk(path, onerror=walk_error, followlinks=False):
        dirs[:] = sorted(name for name in dirs
                         if name not in SKIP_DIRS and not (Path(root) / name).is_symlink())
        for name in sorted(filenames):
            candidate = Path(root) / name
            if candidate.is_symlink() or not candidate.is_file():
                stats.skipped += 1
                continue
            yield candidate


def scan_file(path, stats):
    """Read a small UTF-8 text file, reporting skipped files and errors."""
    try:
        if path.stat().st_size > MAX_BYTES:
            stats.skipped += 1
            LOGGER.warning("Skipping oversized file: %s", path)
            return []
        with path.open("rb") as source:
            data = source.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or b"\x00" in data:
            stats.skipped += 1
            LOGGER.warning("Skipping binary or oversized file: %s", path)
            return []
        try:
            contents = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            stats.skipped += 1
            LOGGER.warning("Skipping non-UTF-8 file: %s", path)
            return []
    except OSError as error:
        stats.errors += 1
        LOGGER.error("Could not read %s: %s", path, error)
        return []
    stats.scanned += 1
    LOGGER.info("Scanning %s", path)
    findings = []
    for number, line in enumerate(contents.splitlines(), start=1):
        findings.extend(scan_line(line, str(path), number))
    return findings


def report(findings, stats, show_secrets=False):
    """Show an organized report without exposing actual values by default."""
    print("\n=== SECRET SCANNER REPORT ===")
    if findings:
        for number, finding in enumerate(findings, start=1):
            # repr() escapes unusual control characters for safe terminal output.
            match = repr(finding.match) if show_secrets else "[REDACTED]"
            print(f"\n{number}. {finding.kind}")
            print(f"   File:  {finding.filename}")
            print(f"   Line:  {finding.line}")
            print(f"   Match: {match}")
    else:
        print("No matching secret patterns found.")
    print(f"\nFiles scanned: {stats.scanned} | Skipped: {stats.skipped} | Errors: {stats.errors}")
    print(f"Potential secrets found: {len(findings)}")
    if stats.errors or stats.skipped:
        print("Some inputs could not be scanned; review the warnings.")
    if findings:
        print("Review findings; regex matches do not prove a credential is valid.")


def main(argv=None):
    """Parse CLI arguments, validate input, scan, and produce a report."""
    parser = argparse.ArgumentParser(
        description="Scan your local files or directories for hardcoded secrets."
    )
    parser.add_argument("path", type=Path, help="File or directory to scan recursively")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Log scan progress for each file")
    parser.add_argument("--show-secrets", action="store_true",
                        help="Display exact matches (use only with safe demo data)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(levelname)s: %(message)s")
    path = args.path.expanduser()
    if path.is_symlink() or not (path.is_file() or path.is_dir()):
        parser.error(f"Input must be an existing regular file or directory: {path}")
    if args.show_secrets:
        LOGGER.warning("Exact matches enabled. Do not publish reports containing real secrets.")
    stats = ScanStats()
    findings = []
    for filename in collect_files(path, stats):
        findings.extend(scan_file(filename, stats))
    report(findings, stats, args.show_secrets)
    # A failed scan is a different outcome from a successful scan with findings.
    return 2 if stats.errors else 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
