# MCP OAuth Callback Safety Auditor

## Pain it solves
Remote MCP adoption moves OAuth consent outside the model context, but unsafe redirect URIs and broad scopes can still turn a convenient connector into an account exposure path.

## Why now
MCP OAuth and zero-touch auth are active discussion topics; teams need quick local checks before shipping connector metadata.

## Install and run
No third-party dependencies are required.

```bash
python mcp_oauth_callback_safety_auditor.py --help
python mcp_oauth_callback_safety_auditor.py --json examples/risky-client.json
```

## Example
```bash
python mcp_oauth_callback_safety_auditor.py examples/risky-client.json
# safe=False high=2 medium=2
```

## Self-check
```bash
python test_mcp_oauth_callback_safety_auditor.py
```

## Roadmap
- Fetch OAuth metadata URLs directly
- Add allowlist policy files
- Emit CI-friendly SARIF

## License
MIT
