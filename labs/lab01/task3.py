import csv
import hashlib
import hmac
import json
from datetime import datetime
from functools import wraps
from pathlib import Path

from shared.student import STUDENT_NAME, VARIANT_NUMBER

DATA_DIR = Path(__file__).parent / "data"
USERS_FILE = DATA_DIR / "users.csv"
LOG_FILE = DATA_DIR / "log.json"

SALT = f"{VARIANT_NUMBER:05d}"
MIN_LENGTH = 10

users_to_register = (
    ("user01", "Crypto@2026"),
    ("user02", "Security@123"),
    ("user03", "Defense@2026"),
    ("user04", "Network@123"),
    ("user05", "Privacy@2026"),
    ("user06", "System@1234"),
    ("user07", "Access@2026"),
    ("user08", "Password@88"),
    ("user09", "Digital@123"),
    ("user10", "Protection@8"),
)

users_db = []


class ValidationError(Exception):
    pass


def generate_hash(password: str, salt: str = "00000") -> str:
    if not password or not salt:
        raise ValueError("Password or salt is empty")

    if len(password) < MIN_LENGTH:
        raise ValidationError("Password is too short")

    return hashlib.sha256((password + salt).encode("utf-8")).hexdigest()


def create_user(username, password):
    return username, generate_hash(password, SALT)


def create_users(users_list):
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    with USERS_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        for username, password in users_list:
            writer.writerow(create_user(username, password))


def read_users():
    with USERS_FILE.open("r", encoding="utf-8", newline="") as file:
        return list(csv.reader(file))


def log_event(func):
    @wraps(func)
    def wrapper(username, password):
        result = False

        try:
            result = func(username, password)
            return result

        finally:
            event = {
                "event": "login",
                "user": username,
                "result": "success" if result else "failure",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "args": [],
                "kwargs": {},
            }

            DATA_DIR.mkdir(parents=True, exist_ok=True)

            logs = []

            if LOG_FILE.exists():
                with LOG_FILE.open("r", encoding="utf-8") as file:
                    logs = json.load(file)

            logs.append(event)

            with LOG_FILE.open("w", encoding="utf-8") as file:
                json.dump(logs, file, indent=4)

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    if not username or not password:
        raise ValueError("Username or password is empty")

    password_hash = generate_hash(password, SALT)

    for saved_user, saved_hash in users_db:
        if saved_user == username:
            return hmac.compare_digest(saved_hash, password_hash)

    return False


def main():
    print(f"Student: {STUDENT_NAME}")
    print(f"Variant: {VARIANT_NUMBER}")
    print(f"Salt: {SALT}")

    try:
        create_users(users_to_register)
        users_db[:] = read_users()

        print("\nREGISTERED USERS")
        print("-" * 80)

        for username, password_hash in users_db:
            print(f"{username:<10} {password_hash}")

        print(f"\nTotal users: {len(users_db)}")

        print("\nLOGIN TESTS")

        tests = (
            ("user08", "Password@88"),
            ("user08", "WrongPassword123"),
            ("unknown", "Unknown@123"),
            ("user01", "short"),
            ("", ""),
        )

        for username, password in tests:
            try:
                result = login(username, password)
                status = "SUCCESS" if result else "FAILURE"
                print(f"{username}: {status}")

            except (ValidationError, ValueError) as error:
                print(f"Validation error: {error}")

        print("\nCSV database created.")
        print("JSON login log saved.")

    except FileNotFoundError as error:
        print(f"File not found: {error}")

    except PermissionError as error:
        print(f"Permission error: {error}")

    except OSError as error:
        print(f"File error: {error}")

    except (ValidationError, ValueError) as error:
        print(f"Error: {error}")


if __name__ == "__main__":
    main()
