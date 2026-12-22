"""Small clean demo app (no secrets, no unsafe eval/shell)."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass


USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")


@dataclass(frozen=True)
class User:
    id: int
    username: str


def validate_username(username: str) -> str:
    value = (username or "").strip()
    if not USERNAME_RE.fullmatch(value):
        raise ValueError("Invalid username format")
    return value


def get_user_by_username(conn: sqlite3.Connection, username: str) -> User | None:
    safe_username = validate_username(username)
    row = conn.execute(
        "SELECT id, username FROM users WHERE username = ? LIMIT 1",
        (safe_username,),
    ).fetchone()
    if row is None:
        return None
    return User(id=int(row[0]), username=str(row[1]))


def main() -> None:
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE)")
        conn.execute("INSERT INTO users (id, username) VALUES (?, ?)", (1, "alice"))
        conn.commit()

        user = get_user_by_username(conn, "alice")
        if user:
            print(f"Found user: {user.username} (id={user.id})")
        else:
            print("User not found")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
