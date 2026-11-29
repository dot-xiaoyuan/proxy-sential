package controlplane

import (
	"encoding/json"
	"net/http"
	"strings"
)

type violationMCPRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	} `json:"params"`
}

func (s *Server) handleViolationMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "只支持只读 MCP 调用")
		return
	}
	var req violationMCPRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req) != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeError(w, 400, "invalid_mcp_request", "MCP 请求无效")
		return
	}
	result := any(nil)
	switch req.Method {
	case "initialize":
		result = map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]string{"name": "proxy-sentinel-violation-readonly", "version": "1"}}
	case "ping":
		result = map[string]any{}
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		result = map[string]any{"tools": []any{
			map[string]any{"name": "list_violation_cases", "description": "查询观察案件，不执行处置", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"account_id": map[string]string{"type": "string"}}}},
			map[string]any{"name": "get_violation_case", "description": "查询观察案件及拟提醒次数", "inputSchema": map[string]any{"type": "object", "required": []string{"case_id"}, "properties": map[string]any{"case_id": map[string]string{"type": "string"}}}},
			map[string]any{"name": "get_violation_timeline", "description": "查询案件的本地观察时间线", "inputSchema": map[string]any{"type": "object", "required": []string{"case_id"}, "properties": map[string]any{"case_id": map[string]string{"type": "string"}}}},
			map[string]any{"name": "list_violation_observations", "description": "查询拟提醒与拟处置观察记录", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"account_id": map[string]string{"type": "string"}}}},
		}}
	case "tools/call":
		ctx, cancel := contextWithRequestTimeout(r.Context())
		defer cancel()
		var data any
		var status int
		var errCode, errMsg string
		switch req.Params.Name {
		case "list_violation_cases":
			data, status, errCode, errMsg = s.queryViolationCases(ctx, req.Params.Arguments["account_id"], "", 20)
		case "get_violation_case":
			id := req.Params.Arguments["case_id"]
			if id == "" || strings.ContainsAny(id, "/\\") {
				writeError(w, 400, "invalid_case_id", "案件编号无效")
				return
			}
			data, status, errCode, errMsg = s.queryViolationCaseByID(ctx, id)
		case "get_violation_timeline":
			id := req.Params.Arguments["case_id"]
			if id == "" || strings.ContainsAny(id, "/\\") {
				writeError(w, 400, "invalid_case_id", "案件编号无效")
				return
			}
			data, status, errCode, errMsg = s.queryViolationTimeline(ctx, id, 30)
		case "list_violation_observations":
			data, status, errCode, errMsg = s.queryViolationObservations(ctx, req.Params.Arguments["account_id"], "", 20)
		default:
			writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32602, "message": "unknown read-only tool"}})
			return
		}
		var encoded []byte
		if status >= 400 {
			encoded, _ = json.Marshal(map[string]any{"error": map[string]string{"code": errCode, "message": errMsg}})
		} else {
			encoded, _ = json.Marshal(data)
		}
		result = map[string]any{"content": []any{map[string]string{"type": "text", "text": string(encoded)}}, "isError": status >= 400}
	default:
		writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
		return
	}
	writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}
