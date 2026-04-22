from __future__ import annotations

import logging
from typing import Any

from strands.hooks import BeforeToolCallEvent, HookProvider, HookRegistry

log = logging.getLogger(__name__)


class ClassifierToolCallBudgetHook(HookProvider):
    """Evita bucles largos del modelo con MCP (p. ej. get_tactics_by_technique repetido)."""

    def __init__(self, max_tool_calls: int) -> None:
        self._max = max_tool_calls
        self._used = 0

    def register_hooks(self, registry: HookRegistry, **kwargs: Any) -> None:
        registry.add_callback(BeforeToolCallEvent, self._on_before_tool)

    def _on_before_tool(self, event: BeforeToolCallEvent) -> None:
        if self._max <= 0:
            return
        if self._used >= self._max:
            log.warning(
                "Clasificador · tope de herramientas · cancelando tool_use (usadas=%s max=%s)",
                self._used,
                self._max,
            )
            event.cancel_tool = (
                "Classifier tool-call budget reached: do not invoke more MCP tools. "
                "Return ClassifierOutput now using MITRE data already retrieved; "
                "add classification_uncertainties where mapping is incomplete."
            )
            return
        self._used += 1
