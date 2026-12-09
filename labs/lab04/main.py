"""Command-line interface for laboratory work 4."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04.analysis import build_report, extract_record
from labs.lab04.api_client import fetch_response
from shared.student import VARIANT_NUMBER


def load_response(path: str | Path) -> Any:
    """Load a local NVD JSON response."""
    with Path(path).open(encoding="utf-8") as file:
        return json.load(file)


def main(argv=None) -> int:
    """Run CVE analysis and generate a JSON report."""
    parser = argparse.ArgumentParser(description="NVD CVE analysis")

    parser.add_argument(
        "--cve",
        required=True,
        help="CVE identifier",
    )

    parser.add_argument(
        "--input",
        type=Path,
        help="Path to local NVD JSON response",
    )

    args = parser.parse_args(argv)

    variant = VARIANT_NUMBER

    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or not 1 <= variant <= 15
    ):
        print("Invalid variant number", file=sys.stderr)
        return 2

    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", args.cve):
        parser.error("Invalid CVE identifier")

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = fetch_response(args.cve)

        record = extract_record(payload, args.cve)

        report = build_report(
            record,
            args.cve,
            variant,
        )

        print(
            json.dumps(
                report,
                ensure_ascii=False,
                indent=4,
            )
        )

    except OSError as error:
        print(f"File error: {error}", file=sys.stderr)
        return 1

    except json.JSONDecodeError:
        print("Invalid JSON file", file=sys.stderr)
        return 1

    except (ValueError, TypeError, KeyError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
