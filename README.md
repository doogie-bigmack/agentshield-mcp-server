# AgentShield MCP Server

An MCP (Model Context Protocol) server that exposes [AgentShield](https://agentshield-api.bigmac-attack.com)'s AI security scanning capabilities as tools for any MCP-compatible client.

## Tools

| Tool | Description | Auth Required |
|------|-------------|---------------|
| `scan_prompt` | Detect prompt injection, jailbreaks, role reassignment | No |
| `scan_output` | Detect PII leaks, credential exposure, system prompt leaks | No |
| `scan_tool` | Assess tool definitions for typosquatting, malicious URLs | Yes |
| `get_threat_intel` | Retrieve threat analytics and patterns | Yes |

## Quick Start

```bash
# Install dependencies
npm install

# Build
npm run build

# Run (set API key for authenticated tools)
export AGENTSHIELD_API_KEY="your-api-key"
npm start
```

## Configuration

| Environment Variable | Description | Default |
|---------------------|-------------|---------|
| `AGENTSHIELD_URL` | AgentShield API base URL | `https://agentshield-api.bigmac-attack.com` |
| `AGENTSHIELD_API_KEY` | API key for authenticated endpoints | _(none)_ |

## MCP Client Configuration

### Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "agentshield": {
      "command": "node",
      "args": ["/path/to/agentshield-mcp-server/dist/index.js"],
      "env": {
        "AGENTSHIELD_API_KEY": "your-api-key"
      }
    }
  }
}
```

### OpenClaw / Generic MCP Client

```json
{
  "mcp": {
    "servers": {
      "agentshield": {
        "command": "node",
        "args": ["/path/to/agentshield-mcp-server/dist/index.js"],
        "env": {
          "AGENTSHIELD_API_KEY": "your-api-key"
        }
      }
    }
  }
}
```

## Use Cases

- **Before LLM calls**: Scan user prompts for injection attacks
- **After LLM calls**: Scan outputs for PII/credential leaks before showing to users
- **Tool vetting**: Scan new MCP tools or API integrations for security risks
- **Security monitoring**: Pull threat intelligence and attack trends

## Development

```bash
npm install
npm run build
npm start
```

## License

MIT — BigMac Attack
