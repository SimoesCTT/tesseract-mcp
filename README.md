<!-- mcp-name: io.github.SimoesCTT/tesseract-mcp -->

# Tesseract MCP

MCP server: SQL-injection candidate verification for **explicitly authorized targets only**.

Free tier: `analyze_url`, `sqli_probe` (host authorization required). Pro US$19/month: full Tesseract CTT SARIF/JSON, form discovery, Boolean/UNION differentials — subscribe: https://buy.stripe.com/28E6oA8iH5xT5RDc5ZbbG0q (full CLI also on Payhip: https://payhip.com/b/25RIu)

Run: `python3 server.py` (stdio MCP).

By Americo Simoes / OLYSSIPO.

## Current original

This MCP wrapper tracks **Tesseract CTT 0.6.5** (59 tests), whose form discovery now ignores commented-out, script/style-embedded, and `<template>` forms and controls spelled inside a textarea's literal-text value. Free tools: `analyze_url` (no requests sent) and `sqli_probe` for **explicitly authorized targets only** — `authorize_host` must exactly match the URL host, findings are candidates for manual validation, never proof.

Install: `pip install tesseract-mcp` (PyPI, version 1.1.1), or run `python3 server.py` from a clone. Stdio MCP, zero dependencies.
