"""Intentionally vulnerable hardcoded credentials in Python.
Synthetic fixtures for scanner demos only — not real credentials.
"""

label = "example-only-not-a-real-value"
api_key = "example-only-not-a-real-api-key"
token = "fake.jwt.token.for.tests.only"
secret = "example-only-signing-secret-not-real"


def connect():
    return password, api_key, token, secret
