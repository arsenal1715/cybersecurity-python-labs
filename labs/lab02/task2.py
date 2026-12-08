import argparse
import csv
import logging
import re
from collections import Counter
from pathlib import Path

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data" / "data" / "data_v08"

SUSPICIOUS_TLD = re.compile(r"\.(xyz|top|zip|click|work)$", re.IGNORECASE)


def load_blacklist(path):
    return {
        line.strip().lower().rstrip(".")
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip()
    }


def analyze_dns(dns_log, blacklist_path, out_csv, min_domain_len):
    blacklist = load_blacklist(blacklist_path)
    statistics = Counter()
    anomalies = []
    total = 0

    long_label = re.compile(
        rf"(?:^|\.)[a-z0-9-]{{{min_domain_len},}}(?:\.|$)",
        re.IGNORECASE,
    )

    logger.info("Reading DNS log: %s", dns_log)

    with dns_log.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required = {"Timestamp", "ClientIP", "Domain", "QueryType"}

        if not required.issubset(reader.fieldnames or []):
            raise ValueError("Invalid CSV columns")

        for row in reader:
            total += 1
            domain = row["Domain"].strip().lower().rstrip(".")
            query_type = row["QueryType"].strip().upper()

            statistics[query_type] += 1
            reasons = []

            if any(domain == item or domain.endswith("." + item) for item in blacklist):
                reasons.append("Blacklisted domain")

            if long_label.search(domain):
                reasons.append("Long subdomain")

            if SUSPICIOUS_TLD.search(domain):
                reasons.append("Suspicious TLD")

            if reasons:
                reason = "; ".join(reasons)

                anomalies.append(
                    {
                        "Timestamp": row["Timestamp"],
                        "ClientIP": row["ClientIP"],
                        "Domain": domain,
                        "QueryType": query_type,
                        "Reason": reason,
                    }
                )

                logger.warning(
                    "%s | %s | %s",
                    row["ClientIP"],
                    domain,
                    reason,
                )

    out_csv.parent.mkdir(parents=True, exist_ok=True)

    with out_csv.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "Timestamp",
                "ClientIP",
                "Domain",
                "QueryType",
                "Reason",
            ],
        )
        writer.writeheader()
        writer.writerows(anomalies)

    print("\n=== DNS QUERY STATISTICS ===")

    for query_type, count in sorted(statistics.items()):
        print(f"{query_type}: {count}")

    print("\n=== ANALYSIS SUMMARY ===")
    print(f"Total queries: {total}")
    print(f"Suspicious queries: {len(anomalies)}")
    print(f"Normal queries: {total - len(anomalies)}")
    print(f"Report saved to: {out_csv}")


def main():
    parser = argparse.ArgumentParser(description="DNS query analyzer - Variant 8")

    parser.add_argument(
        "--dns-log",
        type=Path,
        default=DATA_DIR / "dns_queries.csv",
    )

    parser.add_argument(
        "--blacklist",
        type=Path,
        default=DATA_DIR / "blacklist.txt",
    )

    parser.add_argument(
        "--out-csv",
        type=Path,
        default=DATA_DIR / "dns_anomalies.csv",
    )

    parser.add_argument(
        "--min-domain-len",
        type=int,
        default=30,
    )

    args = parser.parse_args()

    if args.min_domain_len <= 0:
        parser.error("--min-domain-len must be positive")

    logging.basicConfig(
        level=logging.INFO,
        format="[%(levelname)s] %(message)s",
    )

    try:
        analyze_dns(
            args.dns_log,
            args.blacklist,
            args.out_csv,
            args.min_domain_len,
        )
    except (OSError, ValueError, csv.Error) as error:
        logger.error("%s", error)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
