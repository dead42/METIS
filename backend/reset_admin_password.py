#!/usr/bin/env python3
"""Reset a METIS admin password from the terminal.

Run inside the backend container:

    docker exec -it investigation-backend python reset_admin_password.py

The password is never passed as an argument (shell history / process list leak)
— it is prompted for, or generated with --generate and printed once.
"""

import argparse
import getpass
import os
import secrets
import sys

import bcrypt

from auth import PasswordManager
from database import SYSTEM_ADMIN_EMAIL, DatabaseHandler


def _fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def _prompt_for_password() -> str:
    """Prompt twice for a password that satisfies the application policy."""
    if not sys.stdin.isatty():
        password = sys.stdin.readline().rstrip("\n")
        if not password:
            _fail("No password received on stdin. Re-run with -it, or pipe a password.")
        ok, reason = PasswordManager.validate_password_strength(password)
        if not ok:
            _fail(reason)
        return password

    for _ in range(3):
        password = getpass.getpass("New password: ")
        if not password:
            print("Password cannot be empty.")
            continue
        ok, reason = PasswordManager.validate_password_strength(password)
        if not ok:
            print(reason)
            continue
        if password != getpass.getpass("Confirm password: "):
            print("Passwords do not match.")
            continue
        return password
    _fail("Too many invalid attempts.")


def _generate_password() -> str:
    """Generate a random password that satisfies the application policy."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*?"
    while True:
        candidate = ''.join(secrets.choice(alphabet) for _ in range(20))
        if PasswordManager.validate_password_strength(candidate)[0]:
            return candidate


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Reset a METIS admin password.",
        epilog="Example: docker exec -it investigation-backend python reset_admin_password.py",
    )
    parser.add_argument('--email', default=SYSTEM_ADMIN_EMAIL,
                        help=f"Account to reset (default: {SYSTEM_ADMIN_EMAIL})")
    parser.add_argument('--generate', action='store_true',
                        help="Generate a random password and print it once instead of prompting")
    parser.add_argument('--no-force-change', action='store_true',
                        help="Do not require a password change at next login")
    parser.add_argument('--keep-sessions', action='store_true',
                        help="Do not sign out this account's existing sessions")
    args = parser.parse_args()

    email = (args.email or '').strip().lower()
    if not email:
        _fail("An account email is required.")

    try:
        db = DatabaseHandler()
    except Exception as exc:
        _fail(f"Cannot connect to the database: {exc}")

    conn = None
    try:
        conn = db.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            'SELECT id, is_admin FROM analyst_profiles WHERE LOWER(email) = %s',
            (email,),
        )
        row = cursor.fetchone()

        creating = row is None
        if creating and email != SYSTEM_ADMIN_EMAIL:
            _fail(f"No account found for {email}. "
                  f"Only the configured admin ({SYSTEM_ADMIN_EMAIL}) can be recreated.")

        password = _generate_password() if args.generate else _prompt_for_password()
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')
        must_change = not args.no_force_change

        if creating:
            cursor.execute('''
                INSERT INTO analyst_profiles
                    (first_name, last_name, team_name, location, email, password_hash,
                     is_active, is_admin, must_change_password, registration_status)
                VALUES (%s, %s, %s, %s, %s, %s, TRUE, TRUE, %s, 'approved')
                RETURNING id
            ''', (
                os.getenv('ADMIN_FIRST_NAME', 'System'),
                os.getenv('ADMIN_LAST_NAME', 'Administrator'),
                'Administration', 'System', email, password_hash, must_change,
            ))
            analyst_id = cursor.fetchone()[0]
            action = 'created'
        else:
            analyst_id = row[0]
            cursor.execute('''
                UPDATE analyst_profiles
                   SET password_hash = %s,
                       is_active = TRUE,
                       is_admin = TRUE,
                       registration_status = 'approved',
                       must_change_password = %s,
                       failed_login_count = 0,
                       lockout_until = NULL
                 WHERE id = %s
            ''', (password_hash, must_change, analyst_id))
            action = 'reset'

        revoked = 0
        if not args.keep_sessions:
            cursor.execute('DELETE FROM user_sessions WHERE analyst_id = %s', (analyst_id,))
            revoked = cursor.rowcount or 0

        conn.commit()
        cursor.close()
    except SystemExit:
        raise
    except Exception as exc:
        if conn:
            conn.rollback()
        _fail(f"Password reset failed: {exc}")
    finally:
        if conn:
            db.return_connection(conn)

    print(f"\nAdmin password {action} for {email}")
    print(f"  Account unlocked, active, and approved (id {analyst_id})")
    if not args.keep_sessions:
        print(f"  Signed out {revoked} existing session(s)")
    if must_change:
        print("  A password change is required at next login")
    if args.generate:
        print(f"\n  Password: {password}")
        print("  Store this now — it is not saved anywhere and will not be shown again.")
    print()


if __name__ == '__main__':
    main()
