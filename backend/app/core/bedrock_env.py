from __future__ import annotations

import os

from app.core.config import Settings


def ensure_bedrock_env(settings: Settings) -> None:
    if settings.aws_profile:
        os.environ.setdefault("AWS_PROFILE", settings.aws_profile)
    if settings.aws_access_key_id:
        os.environ.setdefault("AWS_ACCESS_KEY_ID", settings.aws_access_key_id)
    if settings.aws_secret_access_key:
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", settings.aws_secret_access_key)
    if settings.aws_session_token:
        os.environ.setdefault("AWS_SESSION_TOKEN", settings.aws_session_token)
    os.environ.setdefault("AWS_REGION", settings.aws_region)
