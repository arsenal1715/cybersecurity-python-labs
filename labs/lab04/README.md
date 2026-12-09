# Laboratory Work 4

## Student information

- Student: Kuzma Rostyslav
- Group: КБ-11з
- Variant: 8

## Topic

CVE vulnerability analysis using the NVD REST API.

## Description

The application retrieves vulnerability information
from the NVD API or a local JSON file, validates
the response and generates a JSON report.

## Variant 8

- CVSS version: 3.1
- Score threshold: 9.0
- Field: scope
- Expected value: CHANGED

The decision is "review" when the CVSS score
is at least 9.0 and the scope is CHANGED.

## Project structure

- analysis.py - vulnerability analysis
- api_client.py - NVD API client
- main.py - command-line interface
- data/nvd_sample.json - local test data
- tests/ - automated tests

## Installation

```bash
pip install -r requirements.txt
```

## Run with local JSON

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

## Run with NVD API

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

The NVD_API_KEY environment variable is optional.

## Testing

```bash
python -m pytest labs/lab04/tests -v
```

Results:

- Analysis tests: 14 passed
- API client tests: 13 passed
- CLI tests: 14 passed
- Total: 41 passed

## Code quality

```bash
python -m ruff check labs/lab04
```

Result: All checks passed.

TRY004 is locally suppressed in analysis.py
to preserve ValueError-based validation.

## Conclusion

The application implements NVD vulnerability
analysis, JSON validation, error handling
and automated testing for variant 8.