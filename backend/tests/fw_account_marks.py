"""Marker strings of the secret tests of the firewall accounts (1.47, B-2). A marker is a value that must NEVER be found in the database, the audit
trail, a log line, an answer of a route that is not its own, a message or a payload. The answers of the replica firewall carry all of them."""

PW_MARK = "PW-MARK-b2"
HASH_MARK = "HASH-MARK-$2y$10$b2"
ARGON_MARK = "ARGON-MARK-$argon2id$b2"
APIKEY_HASH_MARK = "APIKEY-HASH-MARK-b2"
APIKEY_SECRET_MARK = "APIKEY-SECRET-MARK-b2"
OTP_SEED_MARK = "OTP-SEED-MARK-B2"
OTP_URI_MARK = "otpauth://OTP-URI-MARK-b2"
FUTURE_MARK = "FUTURE-SECRET-MARK-b2"
TYPED_PW_MARK = "TYPED-PW-MARK-b2"                 # the part of a password somebody TYPES for a firewall account (B-2b): it must reach the firewall and nothing else
TYPED_PW = TYPED_PW_MARK + "-9z!q"                 # a password that passes the rules (12 to 72 bytes, no name of the account)
ALL_MARKS = (TYPED_PW_MARK, PW_MARK, HASH_MARK, ARGON_MARK, APIKEY_HASH_MARK, APIKEY_SECRET_MARK, OTP_SEED_MARK, OTP_URI_MARK, FUTURE_MARK)

# a public key of an invented ed25519 pair (the private half does not exist anywhere): 32 bytes of 0x07
ED25519_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH jdoe@laptop.test"
ED25519_PRINT = None     # computed by the tests with fw_account_wire.parse_public_key


def user_row(**over) -> dict:
    """A user as ``auth/user/search`` answers it on 26.7.10 (shape from the P2 probe), carrying every marker."""
    row = {
        "uuid": "11111111-1111-4111-8111-111111111111", "uid": "2001", "name": "jdoe", "disabled": "0", "scope": "user", "expires": "",
        "authorizedkeys": "", "%authorizedkeys": ED25519_KEY, "shell": "/bin/sh", "password": HASH_MARK, "scrambled_password": PW_MARK,
        "pwd_changed_at": "1700000000", "landing_page": "/ui/core/dashboard", "comment": "invented", "email": "jdoe@example.test",
        "apikeys": f"AAAAkey1|{APIKEY_HASH_MARK}\nBBBBkey2|{APIKEY_HASH_MARK}", "priv": "page-dashboard-all,page-firewall-rules",
        "language": "en_US", "group_memberships": "1999,2000", "descr": "John Doe", "dashboard": "{}", "menu_favorites": "",
        "is_admin": "0", "shell_warning": "0", "authority_fmt": "[any] administrative", "webauthn_credential": FUTURE_MARK,
        "otp_seed": OTP_SEED_MARK, "otp_uri": OTP_URI_MARK,
    }
    row.update(over)
    return row
