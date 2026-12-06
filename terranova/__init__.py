"""TERA-NOVA — a small-model network operations agent.

Design in one sentence: the vault is the memory, the trees are the state,
and the model only ever sees a budgeted brief that Python assembles for it.

Layout:
    terranova.config   paths, model fleet, budgets
    terranova.vault    Obsidian-style markdown notes (source of truth)
    terranova.index    SQLite/FTS5 derived search index
    terranova.tree     asset tree + exploration tree node helpers
    terranova.policy   command allowlist + scope guard
    terranova.brief    deterministic context assembly (token budget)
    terranova.tools    smolagents tools bound to a session
    terranova.llm      Ollama/LiteLLM model factory
    terranova.runner   the bounded mode loop
    terranova.modes    utility / attack / thinking / dream
"""

__version__ = "0.2.0"
