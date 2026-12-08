import random
from collections import Counter

from shared.student import STUDENT_NAME, VARIANT_NUMBER

passwords = [
    "ThreatH@nt3r",
    "weak123",
    "P3n3trat10n@Test",
    "visitor",
    "Cyber@Defense2023",
    "normal",
    "Incident@R3sp0nse",
    "standard",
    "Risk@Analys1s",
    "typical",
]

criteria = {
    "min_length": 10,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}

forbidden_passwords = {
    "weak123",
    "visitor",
    "normal",
    "standard",
    "typical",
    "admin",
}


def evaluate_password(password, counts):
    min_length = criteria["min_length"]

    if password in forbidden_passwords or len(password) < min_length:
        return "Forbidden"

    checks = [
        any(c.isdigit() for c in password),
        any(c.isupper() for c in password),
        any(not c.isalnum() for c in password),
    ]

    if all(checks):
        if len(password) >= min_length + 4 and counts[password] == 1:
            return "Very strong"
        return "Strong"

    if sum(checks) >= 2:
        return "Medium"

    return "Weak"


def main():
    samples = passwords.copy()
    samples.extend(random.sample(passwords, 3))
    counts = Counter(samples)

    print(f"Student: {STUDENT_NAME}")
    print(f"Variant: {VARIANT_NUMBER}")
    print("\nPASSWORD SECURITY ANALYSIS")
    print("-" * 65)
    print(f"{'Password':<25} {'Length':<8} {'Count':<8} Strength")
    print("-" * 65)

    for password in samples:
        strength = evaluate_password(password, counts)
        print(f"{password:<25} {len(password):<8} {counts[password]:<8} {strength}")

    print("-" * 65)
    print(f"Total passwords: {len(samples)}")
    print(f"Unique passwords: {len(counts)}")


if __name__ == "__main__":
    main()
