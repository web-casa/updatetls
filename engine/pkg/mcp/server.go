package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	MCPProtocolVersion = "2025-03-26"
	MaxMessageBytes    = 4 * 1024 * 1024
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Server implements a strictly read-only Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
type Server struct {
	Version string
}

func NewServer(version string) *Server {
	if version == "" {
		version = "2.4.0"
	}
	return &Server{Version: version}
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 messages from r and writes responses to w.
func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), MaxMessageBytes)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rawObj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &rawObj); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// Validate JSON-RPC 2.0 shape & ID type BEFORE deciding notification suppression (Codex P2-3)
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "invalid request: " + err.Error()},
			})
			continue
		}

		_, hasID := rawObj["id"]
		validID := !hasID || isValidRPCID(req.ID)
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" || !validID {
			respID := json.RawMessage("null")
			if hasID && validID {
				respID = req.ID
			}
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      respID,
				Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request (requires jsonrpc='2.0', non-empty method, and string/number/null id)"},
			})
			continue
		}

		// Suppress response ONLY for valid JSON-RPC notifications (omitted "id")
		if !hasID {
			continue
		}

		resp := s.handleRequest(req)
		if err := enc.Encode(resp); err != nil {
			return fmt.Errorf("write mcp response: %w", err)
		}
	}
	return sc.Err()
}

func isValidRPCID(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return true
	}
	if s[0] == '"' {
		var str string
		return json.Unmarshal(raw, &str) == nil
	}
	if s[0] == '-' || (s[0] >= '0' && s[0] <= '9') {
		var num json.Number
		return json.Unmarshal(raw, &num) == nil
	}
	return false
}

func (s *Server) handleRequest(req rpcRequest) rpcResponse {
	if req.JSONRPC != "2.0" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid jsonrpc version (expected 2.0)"},
		}
	}

	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "updatetls",
					"version": s.Version,
				},
				"instructions": "UpdateTLS read-only cryptographic readiness MCP server. Never modifies system configs or runs unauthorized remote scans.",
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}

	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		payload, isErr := dispatchTool(p.Name, p.Arguments)
		rawJSON, mErr := json.MarshalIndent(payload, "", "  ")
		if mErr != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32603, Message: "failed serializing tool response: " + mErr.Error()},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(rawJSON)},
				},
				"isError": isErr,
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}
