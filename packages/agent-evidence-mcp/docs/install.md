# Install

The `uvx` and pip commands pin the server version. The plugin and extension installers fetch their own manifests.

| client | command |
| --- | --- |
| Claude Code | `claude mcp add agent-evidence -- uvx agent-evidence-mcp@0.2.10` |
| Claude Code plugin | `/plugin install agent-evidence --marketplace probityai/probity` |
| Gemini CLI | `gemini extensions install https://github.com/probityai/probity` |
| Cursor | put `{"mcpServers": {"agent-evidence": {"command": "uvx", "args": ["agent-evidence-mcp@0.2.10"]}}}` in `.cursor/mcp.json` |
| Any stdio client | command `uvx`, arguments `agent-evidence-mcp@0.2.10` |
| pip | `pip install agent-evidence-mcp==0.2.10`, then run `agent-evidence-mcp` |
| Docker | `docker build -t agent-evidence-mcp .` then `docker run -i --rm agent-evidence-mcp` |

The server speaks MCP over stdio, makes no network calls and needs no credentials.

## Start without network access

The server checks evidence offline. With an empty cache, `uvx` first needs to download the server and its dependencies. A client can save the command even when the server fails to start.

On macOS or Linux, run the first command while connected. Run the second with the same user, Python version and uv cache that your client uses. Closing standard input lets the server exit after startup.

```sh
uvx agent-evidence-mcp@0.2.10 </dev/null
UV_OFFLINE=1 uvx agent-evidence-mcp@0.2.10 </dev/null
```

Both commands should exit successfully. If the second reports a missing package, check which cache your client uses or install the pinned package with pip and set the client command to the installed `agent-evidence-mcp` executable with no arguments.

Check the connection with `claude mcp get agent-evidence` or `gemini mcp list`. Look for `Connected` next to the server. To check the tools, run `verify_sample` with `{"scenario": "supported"}` and look for `all_selected_spans_present`.

## Agent frameworks

LangChain and LlamaIndex load the server through their own MCP adapters. Both calls start the pinned stdio server and return its nine tools.

```python
# pip install langchain-mcp-adapters
from langchain_mcp_adapters.client import MultiServerMCPClient

client = MultiServerMCPClient({"agent-evidence": {"transport": "stdio", "command": "uvx", "args": ["agent-evidence-mcp@0.2.10"]}})
tools = await client.get_tools()
```

```python
# pip install llama-index-tools-mcp
from llama_index.tools.mcp import BasicMCPClient, McpToolSpec

tools = await McpToolSpec(client=BasicMCPClient("uvx", args=["agent-evidence-mcp@0.2.10"])).to_tool_list_async()
```
