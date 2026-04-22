from __future__ import annotations

import logging
import os


def setup_app_logging() -> None:
    os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-5s | %(message)s",
        datefmt="%H:%M:%S",
    )

    app_root = logging.getLogger("app")
    if not app_root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(fmt)
        app_root.addHandler(handler)
    app_root.setLevel(logging.INFO)
    app_root.propagate = False

    for name in (
        "urllib3",
        "httpx",
        "httpcore",
        "chromadb",
        "chromadb.telemetry.product.posthog",
        "huggingface_hub",
        "transformers",
        "sentence_transformers",
        "torch",
        "botocore",
        "boto3",
        "s3transfer",
    ):
        logging.getLogger(name).setLevel(logging.WARNING)

    logging.getLogger("strands.tools.structured_output").setLevel(logging.CRITICAL)
