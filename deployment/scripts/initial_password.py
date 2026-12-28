"""Secure interactive password entry for one-time account bootstrap."""
import getpass


def read_initial_password() -> str:
    password = getpass.getpass('Initial regulator password (12+ characters): ')
    confirmation = getpass.getpass('Repeat initial regulator password: ')
    if password != confirmation:
        raise SystemExit('passwords do not match')
    if len(password) < 12:
        raise SystemExit('password must contain at least 12 characters')
    return password
