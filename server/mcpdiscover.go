package server

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/mcphttp"
)

// mcpClient defines the shared interface of a connected MCP server across
// stdio, Streamable HTTP, and SSE transports.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

type pathLookup interface {
	LookPath(file string) (string, error)
}

type execPathLookup struct{}

func (execPathLookup) LookPath(file string) (string, error) {
	assert.That(file != "", "file name must not be empty")
	return exec.LookPath(file)
}

// resolveStdioMCPCommand selects a local playwright-mcp binary when an MCP
// server uses `npx @playwright/mcp ...`, or leaves the command as written.
func resolveStdioMCPCommand(command string, args []string) (resolved string, resolvedArgs []string) {
	return resolveStdioMCPCommandWith(command, args, execPathLookup{})
}

func resolveStdioMCPCommandWith(command string, args []string, finder pathLookup) (resolved string, resolvedArgs []string) {
	assert.That(finder != nil, "path finder must not be nil")
	out := append([]string(nil), args...)
	if filepath.Base(strings.TrimSpace(command)) != "npx" {
		return command, out
	}
	pkgIdx := -1
	for i, arg := range out {
		if arg == "-y" || arg == "--yes" || strings.HasPrefix(arg, "-") {
			continue
		}
		if arg == "@playwright/mcp" || strings.HasPrefix(arg, "@playwright/mcp@") {
			pkgIdx = i
		}
		break
	}
	if pkgIdx < 0 {
		return command, out
	}
	if bin, err := finder.LookPath("playwright-mcp"); err == nil && strings.TrimSpace(bin) != "" {
		rest := make([]string, 0, len(out)-1)
		for i, arg := range out {
			if i == pkgIdx || (i < pkgIdx && (arg == "-y" || arg == "--yes")) {
				continue
			}
			rest = append(rest, arg)
		}
		assert.That(bin != "", "resolved binary path must not be empty")
		return bin, rest
	}
	return command, out
}

// connectMCP dials one MCP server for its transport. Callers must call Close.
func connectMCP(ctx context.Context, m *db.MCPServer, workDir string) (mcpClient, error) {
	assert.That(ctx != nil && m != nil, "context and MCP server config must not be nil")
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing a command")
		}
		cmd, args := resolveStdioMCPCommand(m.Command, jsonStrSlice(m.Args))
		return newStdioMCPClient(ctx, m.Name, workDir, cmd, jsonStrMap(m.Env), args...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing a URL")
		}
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing a URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

func closeMCPClient(cl mcpClient, name string) {
	assert.That(cl != nil, "mcp client must not be nil")
	if err := cl.Close(); err != nil {
		log.Printf("[mcp] close %s: %v", name, err)
	}
	assert.That(name != "" || cl != nil, "mcp client close finished")
}

// discoverAndCacheMCP connects to one MCP server, lists its tools, and saves
// the tool list in mcp_tools_cache.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	assert.That(s != nil && ctx != nil && m != nil, "server, context, and MCP config must not be nil")
	cl, err := connectMCP(ctx, m, s.m.dir)
	if err != nil {
		return err
	}
	defer closeMCPClient(cl, m.Name)
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	assert.That(len(tools) == len(ts), "cached tool count must match discovered tools")
	log.Printf("[mcp] %s discovered and cached %d tools", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for each enabled MCP server
// that has no cached tools. It runs one server at a time and logs errors.
func (s *Server) discoverEmptyMCPsOnStartup(ctx context.Context) {
	assert.That(s != nil && s.m != nil && s.m.pg != nil, "server database must not be nil")
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: failed to read list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		discoverCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(discoverCtx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery of %s failed: %v", m.Name, err)
		}
		cancel()
	}
	assert.That(s.ctx != nil, "server context must remain non-nil")
}
