"""Fast Python 3.11+ stdlib unit test suite for Signet."""

import os

# Signet defaults to Tailscale-identity auth with legacy OAuth/master-token
# paths off. Most upstream-era tests exercise those legacy paths explicitly;
# identity tests override these flags off in env_overrides.
os.environ.setdefault("SIGNET_OAUTH_ENABLED", "1")
os.environ.setdefault("SIGNET_MASTER_TOKEN_ENABLED", "1")
