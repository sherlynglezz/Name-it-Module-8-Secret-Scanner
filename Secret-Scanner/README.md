# Module 8 Final Project — Secret Scanner

**Author:** Sherlyn Hernandez  
**Course:** Software Development / Security  
**Date:** December 19, 2026

## Purpose

Secret Scanner is a Python command-line tool that checks local files and
directories for potentially hardcoded credentials. It helps developers find
accidental exposures during code review and before release, reducing risks
associated with insecure application configuration and credential management.

The scanner is read-only and works offline. It never attempts to authenticate
with detected credentials. The demo files contain fictional classroom values,
not real credentials.

## Requirements

- Python 3.10 or later
- No third-party Python packages required (standard library only)
- A terminal, such as PowerShell or the integrated terminal in VS Code

## Project files

- `secret_scanner.py`: scanner, regex rules, reporting, and CLI.
- `demo_files/`: fictional positive and negative examples, including a
  nested directory to demonstrate recursive scanning.
- `tests/test_scanner.py`: automated unit and CLI tests.
- `.gitignore`: excludes virtual environments, Python caches, local environment
  files and logs from Git commits.

## How to run

Open the project folder containing `secret_scanner.py` in VS Code. Open
**Terminal > New Terminal** and run the following commands:

```powershell
python secret_scanner.py --help
python secret_scanner.py demo_files/sample_config.txt --show-secrets
python secret_scanner.py demo_files --show-secrets --verbose
python secret_scanner.py demo_files/clean.txt
```

On Windows, if the `python` command is unavailable but the Python launcher
is installed, replace `python` with `py`.

For your own authorized files, use the default redacted report:

```powershell
python secret_scanner.py "C:\\path\\to\\your\\project" --verbose
```

Use `--show-secrets` **only with the fictional demo files** or when the
environment is appropriately secured. Real secret values must not be copied
into screenshots, public reports, logs, or GitHub.

## Detection logic

The tool uses Python's `re` module to compile nine patterns. Provider-specific
rules check distinctive prefixes and lengths; generic rules look for
credential field names followed by literal assignments. The file is scanned
line by line, and each finding records its filename, one-based line number,
type, and matched value.

| Pattern | Detection rule |
| --- | --- |
| GitHub classic token | Classic token prefix followed by 36 alphanumeric characters |
| GitHub fine-grained token | Fine-grained token prefix followed by 82 allowed characters |
| GitLab access token | Personal access token prefix followed by 20 allowed characters |
| JSON Web Token (JWT) | Three dot-separated URL-safe segments, with a header beginning with the recognizable JSON prefix |
| PEM private key | BEGIN marker for a private key, including RSA, EC, and OpenSSH types |
| Hardcoded password | Password, passwd, pwd, or db_password assignment with a literal of at least six characters |
| Generic API key | api_key or apikey assignment with a literal of at least 12 characters |
| Generic access token | Token, access_token, auth_token or refresh_token assignment with a literal of at least 12 characters |
| Client secret | client_secret or secret_key assignment with a literal of at least 12 characters |

The first five rules are adapted from the requested
[regextokens pattern catalog](https://github.com/odomojuli/regextokens).
The final four are additional keyword-based rules written for this project.
Specific rules are evaluated before generic rules; overlapping matches are
deduplicated. Common placeholders and direct environment-variable calls are
filtered to reduce false positives. Private keys are reported by their header
rather than exposing the key body.

## Example output

Running the directory scan with the safe demo values produces five findings:

```text
=== SECRET SCANNER REPORT ===

1. Hardcoded password
   File:  demo_files/sample_config.txt
   Line:  3
   Match: 'ClassroomDemo!29'

...

Files scanned: 3 | Skipped: 0 | Errors: 0
Potential secrets found: 5
Review findings; regex matches do not prove a credential is valid.
```

Windows displays backslashes in file paths. The clean example reports zero
findings.

## Logging and error handling

`argparse` provides required input, help, and invalid-path messages.
`--verbose` enables progress logging. The scanner automatically walks
subdirectories and skips common dependency, cache and Git metadata directories.
It does not follow symbolic links. Binary files, unsupported encodings and
files larger than 5 MiB are skipped with warnings. Read errors are logged
without recording the matched secret values.

Exit codes:

- **0**: No findings and no scan errors.
- **1**: Potential secrets found.
- **2**: Invalid input or file/directory read errors.

A scan that skips files may be incomplete even when there are no findings.

## Testing

Run the included automated tests from the project folder:

```powershell
python -m unittest discover -s tests -v
```

The tests cover all nine regex rules, clean input, duplicate matches, multiple
matches on a line, line numbers, recursive directory scanning, binary-file
handling, output redaction, valid CLI inputs and invalid paths.

## Limitations and remediation

Regex can identify a suspicious shape, not determine whether a credential is
active. Legitimate strings may match, and obfuscated, short, multiline,
unsupported or newly introduced credential formats may be missed. The tool
scans the current local UTF-8 text files, not Git history or binary content.
It should supplement, not replace, a professional secret scanner and secure
code review.

If a real secret is found, report it to the security owner, revoke or rotate
the exposed credential, remove it from source code and store the replacement
in a secrets manager or secure environment variable. Review Git history if
the secret was previously committed. Treat findings and reports as sensitive
information.

## References

- [regextokens — regex catalog for API and OAuth tokens](https://github.com/odomojuli/regextokens)
- [Python documentation — argparse](https://docs.python.org/3/library/argparse.html)
- [Python documentation — regular expressions](https://docs.python.org/3/library/re.html)
