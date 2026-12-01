"""IfixSeeker — audit AI agents across five safety pillars.

Upgrade of iFixAi (ifixai-ai/iFixAi, Apache-2.0, 47,633 stars): the
original audits agents with a judge model in a business simulation;
IfixSeeker adds a free local-model judge (Ollama, with a built-in
heuristic fallback), MCP-server endpoint auditing, and automatic
business-fixture generation from the agent's own source code.

AUTHORISED USE ONLY — only audit agents and systems you own or have
written permission to test.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
