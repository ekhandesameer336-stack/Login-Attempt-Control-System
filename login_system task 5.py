#!/usr/bin/env python3
"""Login Attempt Control System (a learning demo).

After 3 failed logins, a username is locked for 60 seconds.
Passwords are stored as salted hashes, never as plain text.
Lockouts are saved, so restarting the program does not clear them.
"""

import getpass
import hashlib
import hmac
import json
import math
import os
import re
import sys
import time

MAX_ATTEMPTS = 3
LOCKOUT_SECONDS = 60
MIN_PASSWORD_LENGTH = 8
ITERATIONS = 600_000          # makes each password guess slower
DATA_FILE = "login_data.json"


def hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS).hex()


class LoginSystem:
    def __init__(self, path=DATA_FILE, clock=time.time):
        self.path = path
        self.clock = clock   # replaceable, so tests need not wait
        self.data = {"users": {}, "attempts": {}}
        if os.path.exists(path):
            # A damaged file raises an error instead of silently
            # being replaced, which would erase users and lockouts.
            with open(path, encoding="utf-8") as handle:
                self.data = json.load(handle)

    def _save(self):
        temporary = self.path + ".tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        with os.fdopen(os.open(temporary, flags, 0o600), "w",
                       encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2)
        os.replace(temporary, self.path)   # avoids a half-written file

    @staticmethod
    def normalize(username: str) -> str:
        name = username.strip().lower()
        if not re.fullmatch(r"[a-z0-9_.-]{3,30}", name):
            raise ValueError("Username must be 3-30 characters: "
                             "letters, numbers, dot, dash or underscore.")
        return name

    def register(self, username: str, password: str) -> None:
        name = self.normalize(username)
        if name in self.data["users"]:
            raise ValueError("That username is already taken.")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
        salt = os.urandom(16)
        self.data["users"][name] = {
            "salt": salt.hex(), "hash": hash_password(password, salt)}
        # Registering must not clear an existing lockout.
        self._save()

    def seconds_locked(self, username: str) -> int:
        """Seconds left on a lockout; 0 if the user may try to log in."""
        record = self.data["attempts"].get(self.normalize(username), {})
        return max(0, math.ceil(record.get("locked_until", 0) - self.clock()))

    def login(self, username: str, password: str):
        """Return (success, message)."""
        name = self.normalize(username)
        wait = self.seconds_locked(name)
        if wait:
            # Even the correct password is refused during a lockout.
            return False, f"Locked. Try again in {wait} seconds."

        user = self.data["users"].get(name)
        # Unknown users get the same work and messages as real ones,
        # so a failed login does not reveal which usernames exist.
        salt = bytes.fromhex(user["salt"]) if user else bytes(16)
        attempt_hash = hash_password(password, salt)
        if user and hmac.compare_digest(attempt_hash, user["hash"]):
            self.data["attempts"].pop(name, None)   # reset the counter
            self._save()
            return True, "Login successful."

        record = self.data["attempts"].get(name, {})
        # An expired lockout starts a fresh set of attempts.
        failures = 0 if record.get("locked_until") else record.get("failures", 0)
        failures += 1
        record = {"failures": failures}
        if failures >= MAX_ATTEMPTS:
            record["locked_until"] = self.clock() + LOCKOUT_SECONDS
            message = (f"Too many failed attempts. "
                       f"Locked for {LOCKOUT_SECONDS} seconds.")
        else:
            message = (f"Incorrect username or password. "
                       f"{MAX_ATTEMPTS - failures} attempt(s) left.")
        self.data["attempts"][name] = record
        self._save()
        return False, message


def main() -> int:
    try:
        system = LoginSystem()
        while True:
            print("\n=== Login System ===\n1. Register\n2. Log in\n3. Exit")
            choice = input("Choose: ").strip()
            if choice == "3":
                break
            if choice not in ("1", "2"):
                print("Please enter 1, 2 or 3.")
                continue
            try:
                name = system.normalize(input("Username: "))
                if choice == "1":
                    password = getpass.getpass("New password: ")
                    if getpass.getpass("Confirm password: ") != password:
                        print("The passwords do not match.")
                        continue
                    system.register(name, password)
                    print("Account created.")
                else:
                    wait = system.seconds_locked(name)
                    if wait:
                        print(f"Locked. Try again in {wait} seconds.")
                        continue
                    _, message = system.login(name, getpass.getpass("Password: "))
                    print(message)
            except ValueError as exc:
                print(exc)
    except (KeyboardInterrupt, EOFError):
        print()
    except (OSError, ValueError) as exc:
        print(f"Could not use {DATA_FILE}: {exc}")
        return 1
    print("Goodbye!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
