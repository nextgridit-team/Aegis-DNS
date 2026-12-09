// Package toolinfo is the transport-neutral description of one MCP tool. The MCP catalogue
// produces it and the REST capability manifest embeds it, so the manifest cannot claim a
// different tool set from the one the MCP server registers.
package toolinfo

// Tool is one MCP tool as an agent-facing manifest states it: the name, the minimum scope,
// whether calling it can destroy state, and the description the client shows. It carries no
// handler and no schema; those stay in internal/mcp.
type Tool struct {
	Name        string `json:"name"`
	Scope       string `json:"scope"`
	Destructive bool   `json:"destructive"`
	Description string `json:"description"`
}
