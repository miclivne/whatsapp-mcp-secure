# WhatsApp MCP Bridge (Security-Hardened)

A security-hardened, read-only bridge that connects WhatsApp to Claude Desktop via the Model Context Protocol (MCP). Automatically syncs messages from selected WhatsApp groups so Claude can summarize discussions, analyze shared links, and answer questions about your group conversations.

## Architecture

```
WhatsApp ──► Go Bridge (whatsmeow) ──► SQLite ──► Python MCP Server ──► Claude Desktop
                 │                        │              │
                 ├─ Unix Socket only      ├─ Read-only   ├─ stdio transport
                 ├─ API Token auth        │  mode (?ro)  ├─ 9 read tools
                 ├─ Group whitelist       │              └─ 0 write tools
                 ├─ HMAC-signed config    │
                 ├─ Content sanitization  │
                 └─ Rate limiting         │
```

## Security Features

This bridge was built with a security-first approach. Every design decision prioritizes data protection:

| # | Feature | What It Does |
|---|---------|-------------|
| 1 | **Read-Only** | 9 read tools, 0 send/write tools. Claude cannot modify any WhatsApp state |
| 2 | **Group Whitelist** | Only messages from explicitly selected groups are stored. Private chats are never synced |
| 3 | **Unix Domain Socket** | No TCP port exposed. Zero network attack surface |
| 4 | **API Token Auth** | 256-bit random Bearer token required on every request. Constant-time comparison prevents timing attacks |
| 5 | **HMAC-Signed Config** | Whitelist file integrity verified with HMAC-SHA256. Key stored in macOS Keychain |
| 6 | **Immutable Config** | `chflags uchg` prevents whitelist modification outside the bridge |
| 7 | **History Sync Buffering** | Messages buffered until whitelist is loaded, preventing data leakage during startup |
| 8 | **Content Sanitization** | Prompt injection patterns (SYSTEM:, [INST], ChatML, CDATA, zero-width chars) stripped at storage layer |
| 9 | **Rate Limiting** | Token-bucket rate limiter on download endpoint (5 burst, 1/sec refill) |
| 10 | **Restricted Permissions** | All sensitive files chmod 0600, directories 0700 |
| 11 | **Path Traversal Protection** | Media filenames sanitized with `filepath.Base()` |
| 12 | **Request Size Limits** | HTTP request bodies capped at 1KB via `MaxBytesReader` |

## Quick Start

### Prerequisites

- macOS (tested on macOS 13+)
- [Go](https://go.dev/) 1.21+
- [Python](https://python.org/) 3.10+
- [uv](https://docs.astral.sh/uv/) (Python package manager)
- [Claude Desktop](https://claude.ai/download)

### Option 1: Automated Setup

```bash
bash setup-whatsapp-mcp-readonly.sh
```

This script handles everything: installs dependencies, builds the Go bridge, sets up the Python MCP server, and configures Claude Desktop.

### Option 2: Manual Setup

#### 1. Build the Go Bridge

```bash
cd whatsapp-bridge
go build -o whatsapp-bridge .
```

#### 2. Set Up the Python MCP Server

```bash
cd whatsapp-mcp-server
uv venv
uv pip install "mcp[cli]>=1.6.0"
```

#### 3. Configure Claude Desktop

Add this to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "whatsapp-readonly": {
      "command": "uv",
      "args": ["--directory", "/path/to/whatsapp-mcp-server", "run", "main.py"]
    }
  }
}
```

#### 4. First Run

```bash
cd whatsapp-bridge
./whatsapp-bridge
```

On first run:
1. Scan the QR code with your WhatsApp app
2. Select which groups to sync (interactive menu)
3. The bridge will sync message history and begin listening for new messages

## Usage

Once running, ask Claude things like:

- "Summarize what happened in my WhatsApp groups today"
- "What links were shared in [group name] this week?"
- "What was the main discussion topic in [group name]?"
- "Show me messages from [person] in the last 3 days"
- "Download the image shared in [group name] yesterday"

## MCP Tools

| Tool | Description |
|------|-------------|
| `list_chats` | List all synced WhatsApp chats |
| `list_messages` | Search/filter messages by date, sender, chat, or keyword |
| `get_chat` | Get chat metadata by JID |
| `get_message_context` | Get surrounding messages for context |
| `search_contacts` | Search contacts by name or phone number |
| `get_contact_chats` | Get all chats involving a specific contact |
| `get_last_interaction` | Get most recent message with a contact |
| `get_direct_chat_by_contact` | Find a direct chat by phone number |
| `download_media` | Download images, videos, and documents from messages |

## Managing Groups

Change which groups are synced at any time:

```bash
cd whatsapp-bridge
./whatsapp-bridge --select-groups
```

## File Structure

```
whatsapp-mcp-secure/
├── whatsapp-bridge/           # Go bridge (core)
│   ├── main.go                # Security-hardened bridge
│   ├── go.mod
│   ├── go.sum
│   └── store/                 # Runtime data (gitignored)
│       ├── whatsapp.db        # WhatsApp session (0600)
│       ├── messages.db        # Message store (0600)
│       ├── api_token           # 256-bit auth token (0600)
│       ├── bridge.sock         # Unix domain socket (0600)
│       ├── group_whitelist.json # HMAC-signed config (0600, uchg)
│       ├── group_whitelist.json.sig # HMAC signature (0600, uchg)
│       └── hmac_key            # HMAC key fallback (0600)
├── whatsapp-mcp-server/       # Python MCP server
│   ├── main.py                # MCP tool definitions
│   ├── whatsapp.py            # Read-only data layer
│   └── pyproject.toml
├── setup-whatsapp-mcp-readonly.sh  # Automated setup script
├── .gitignore
├── LICENSE
└── README.md
```

## Security Notes

- **No data leaves your machine.** The bridge runs locally, stores data locally, and communicates with Claude Desktop via stdio.
- **WhatsApp session keys** are stored in `store/whatsapp.db` with 0600 permissions. Guard this file carefully.
- **The API token** is auto-generated on first run. If compromised, delete `store/api_token` and restart the bridge.
- **HMAC key** is stored in macOS Keychain when available, with a file-based fallback.
- **To revoke access**, simply stop the bridge and delete the `store/` directory.

## Contributing

Contributions are welcome! Please ensure any changes maintain or improve the security posture. Run through the security checklist:

1. No new TCP/network endpoints
2. No new write operations to WhatsApp
3. All user input sanitized
4. All new files created with restrictive permissions
5. No secrets logged or printed

## License

MIT License - see [LICENSE](LICENSE) for details.

## Acknowledgments

- [whatsmeow](https://github.com/tulir/whatsmeow) - Go library for WhatsApp Web multidevice API
- [FastMCP](https://github.com/jlowin/fastmcp) - Python MCP framework
- [Model Context Protocol](https://modelcontextprotocol.io/) - Open protocol for AI tool integration
