package controlplane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"proxy-sentinel/internal/store"
)

type mcpJSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

var mcpReadOnlyAnnotations = map[string]any{
	"readOnlyHint":    true,
	"destructiveHint": false,
	"idempotentHint":  true,
	"openWorldHint":   false,
}

func mcpToolDef(name, description string, properties map[string]any, required []string) map[string]any {
	schema := map[string]any{
		"type":       "object",
		"properties": properties,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return map[string]any{
		"name":        name,
		"description": description,
		"inputSchema": schema,
		"annotations": mcpReadOnlyAnnotations,
	}
}

func mcpToolCatalog() []any {
	return []any{
		mcpToolDef(
			"check_ip_router_status",
			"查询指定 IP 当前及近 N 天是否使用路由器或共享代理，返回实时在线状态、绑定账号、品牌型号、置信度与历史观测记录",
			map[string]any{
				"ip":              map[string]any{"type": "string", "description": "待查询的 IPv4 或 IPv6 地址"},
				"days":            map[string]any{"type": "integer", "description": "历史回溯天数（1–30，默认 7）", "minimum": 1, "maximum": 30},
				"include_history": map[string]any{"type": "boolean", "description": "是否包含历史回溯（默认 true，false 仅查实时状态）"},
			},
			[]string{"ip"},
		),
		mcpToolDef(
			"check_account_router_status",
			"查询指定认证账号名下全部在线与近 N 天设备是否使用路由器或共享代理",
			map[string]any{
				"account_id":      map[string]any{"type": "string", "description": "待查询的校园网认证账号"},
				"days":            map[string]any{"type": "integer", "description": "历史回溯天数（1–30，默认 7）", "minimum": 1, "maximum": 30},
				"include_history": map[string]any{"type": "boolean", "description": "是否包含历史回溯（默认 true，false 仅查实时状态）"},
			},
			[]string{"account_id"},
		),
		mcpToolDef(
			"batch_check_router_status",
			"批量查询多个 IP 或认证账号是否使用路由器或共享代理（单次最多 100 个目标）",
			map[string]any{
				"ips":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "待批量查询的 IP 列表"},
				"account_ids":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "待批量查询的认证账号列表"},
				"days":            map[string]any{"type": "integer", "description": "历史回溯天数（1–30，默认 7）", "minimum": 1, "maximum": 30},
				"include_history": map[string]any{"type": "boolean", "description": "是否包含历史回溯（默认 true，false 仅查实时状态）"},
			},
			nil,
		),
		mcpToolDef(
			"list_router_devices",
			"按条件分页拉取已确认或疑似路由器、共享代理名单，支持只看当前在线或包含近期历史",
			map[string]any{
				"verdict":     map[string]any{"type": "string", "enum": []string{"all", "confirmed", "suspected"}, "description": "判定级别过滤"},
				"category":    map[string]any{"type": "string", "enum": []string{"all", "router", "shared_proxy"}, "description": "风险类型过滤"},
				"online_only": map[string]any{"type": "boolean", "description": "是否仅返回当前在线设备（默认 true）"},
				"days":        map[string]any{"type": "integer", "description": "包含离线历史时的回溯天数（1–30，默认 7）"},
				"q":           map[string]any{"type": "string", "description": "按 IP、账号、MAC、品牌或型号关键词过滤"},
				"page":        map[string]any{"type": "integer", "description": "页码（从 1 开始）"},
				"limit":       map[string]any{"type": "integer", "description": "每页数量（1–100，默认 20）"},
			},
			nil,
		),
		mcpToolDef(
			"get_device_profile",
			"查询单个终端的识别档案、历史关联账号与 IP、接入位置（槽位/端口/VLAN）及协议指纹摘要",
			map[string]any{
				"endpoint_id": map[string]any{"type": "string", "description": "终端标识（如 mac:9c:47:82:fa:15:fa）"},
				"ip":          map[string]any{"type": "string", "description": "若未提供 endpoint_id，可按当前在线 IP 自动定位终端"},
				"mac":         map[string]any{"type": "string", "description": "若未提供 endpoint_id，可按 MAC 地址定位终端"},
			},
			nil,
		),
		mcpToolDef(
			"get_ip_shared_evidence",
			"查询指定 IP 的共享与路由器判定摘要、证据时间线及近期策略命中记录",
			map[string]any{
				"ip":    map[string]any{"type": "string", "description": "目标 IP 地址"},
				"limit": map[string]any{"type": "integer", "description": "返回证据条数上限（1–50，默认 20）"},
			},
			[]string{"ip"},
		),
		mcpToolDef(
			"get_overview_summary",
			"获取当前防代理系统的实时全局态势：认证在线 IP 总数、IPv4/IPv6、确认与疑似风险数、异常上网行为与案件概览",
			map[string]any{},
			nil,
		),
		mcpToolDef(
			"list_behavior_anomalies",
			"查询近期异常上网行为告警（被控外连、挖矿/木马、违规占网等），支持按关键词/分类/严重度/状态过滤",
			map[string]any{
				"q":        map[string]any{"type": "string", "description": "按 IP、账号或目标域名搜索"},
				"category": map[string]any{"type": "string", "description": "异常分类"},
				"severity": map[string]any{"type": "string", "description": "紧急程度（critical / high / medium / low）"},
				"status":   map[string]any{"type": "string", "description": "核实状态（open / confirmed / false_positive / whitelisted）"},
				"page":     map[string]any{"type": "integer", "description": "页码（默认 1）"},
				"limit":    map[string]any{"type": "integer", "description": "每页条数（1–50，默认 20）"},
			},
			nil,
		),
		mcpToolDef(
			"list_violation_cases",
			"查询观察案件列表（只读，不执行处置）",
			map[string]any{
				"account_id": map[string]any{"type": "string", "description": "按认证账号过滤"},
			},
			nil,
		),
		mcpToolDef(
			"get_violation_case",
			"查询观察案件详情及拟提醒次数",
			map[string]any{
				"case_id": map[string]any{"type": "string", "description": "案件编号"},
			},
			[]string{"case_id"},
		),
		mcpToolDef(
			"get_violation_timeline",
			"查询案件的本地观察时间线",
			map[string]any{
				"case_id": map[string]any{"type": "string", "description": "案件编号"},
			},
			[]string{"case_id"},
		),
		mcpToolDef(
			"list_violation_observations",
			"查询拟提醒与拟处置观察记录",
			map[string]any{
				"account_id": map[string]any{"type": "string", "description": "按认证账号过滤"},
			},
			nil,
		),
	}
}

func newMCPSessionID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "mcp_" + hex.EncodeToString(b)
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
}

func decodeMCPArgs(raw json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func normalizeMACForEndpointID(raw string) string {
	clean := strings.ToLower(strings.TrimSpace(raw))
	clean = strings.ReplaceAll(clean, "-", ":")
	if strings.HasPrefix(clean, "mac:") {
		return clean
	}
	if clean == "" {
		return ""
	}
	return "mac:" + clean
}

// handleViolationMCP 实现标准 Streamable HTTP MCP 2025-03-26 只读服务端（POST/DELETE /api/v1/mcp）。
func (s *Server) handleViolationMCP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "本 MCP 服务采用无推送 Streamable HTTP 模式，请使用 POST 发送 JSON-RPC 请求")
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "只支持只读 MCP 调用")
		return
	}

	var req mcpJSONRPCRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil || req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		writeError(w, http.StatusBadRequest, "invalid_mcp_request", "MCP 请求无效")
		return
	}

	if sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sessionID != "" {
		w.Header().Set("Mcp-Session-Id", sessionID)
	}

	switch req.Method {
	case "initialize":
		if w.Header().Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", newMCPSessionID())
		}
		writeMCPResult(w, req.ID, map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]string{
				"name":    "proxy-sentinel-mcp",
				"version": "1.1.0",
			},
			"instructions": "深澜防代理监测系统只读 MCP 服务。所有工具均为只读研判与证据查询，不执行任何下线、封禁或策略修改操作。",
		})
		return

	case "ping":
		writeMCPResult(w, req.ID, map[string]any{})
		return

	case "notifications/initialized", "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
		return

	case "tools/list":
		writeMCPResult(w, req.ID, map[string]any{"tools": mcpToolCatalog()})
		return

	case "tools/call":
		var params mcpToolCallParams
		if err := decodeMCPArgs(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			writeMCPError(w, req.ID, -32602, "invalid tools/call params")
			return
		}
		setAPITokenCallTrace(r.Context(), params.Name, "")
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()

		data, isErr, rpcErrCode, rpcErrMsg := s.executeMCPTool(ctx, params.Name, params.Arguments)
		if rpcErrCode != 0 {
			writeMCPError(w, req.ID, rpcErrCode, rpcErrMsg)
			return
		}
		encoded, _ := json.Marshal(data)
		writeMCPResult(w, req.ID, map[string]any{
			"content":           []any{map[string]string{"type": "text", "text": string(encoded)}},
			"structuredContent": data,
			"isError":           isErr,
		})
		return

	default:
		// 未带 id 的未知通知按 JSON-RPC 2.0 静默接受；带 id 的未知方法返回 -32601。
		if len(req.ID) == 0 || string(req.ID) == "null" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeMCPError(w, req.ID, -32601, "method not found")
	}
}

func (s *Server) executeMCPTool(ctx context.Context, name string, rawArgs json.RawMessage) (data any, isError bool, rpcErrCode int, rpcErrMsg string) {
	switch name {
	case "check_ip_router_status":
		var args struct {
			IP             string `json:"ip"`
			Days           int    `json:"days"`
			IncludeHistory *bool  `json:"include_history"`
		}
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "参数格式无效"}, true, 0, ""
		}
		ip, family, ok := normalizeOpenIP(args.IP)
		if !ok {
			return map[string]any{"error": "请提供合法的 IPv4 或 IPv6 地址"}, true, 0, ""
		}
		days := args.Days
		if days == 0 {
			days = openDefaultWindowDays
		}
		if days < 1 || days > openMaxWindowDays {
			return map[string]any{"error": "days 必须在 1 到 30 之间"}, true, 0, ""
		}
		includeHistory := true
		if args.IncludeHistory != nil {
			includeHistory = *args.IncludeHistory
		}
		res, err := s.queryOpenIPRouterStatusWithOptions(ctx, ip, family, days, includeHistory)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, 0, ""
		}
		return res, false, 0, ""

	case "check_account_router_status":
		var args struct {
			AccountID      string `json:"account_id"`
			Days           int    `json:"days"`
			IncludeHistory *bool  `json:"include_history"`
		}
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "参数格式无效"}, true, 0, ""
		}
		acct := strings.TrimSpace(args.AccountID)
		if acct == "" || len(acct) > 128 {
			return map[string]any{"error": "请提供有效的认证账号"}, true, 0, ""
		}
		days := args.Days
		if days == 0 {
			days = openDefaultWindowDays
		}
		if days < 1 || days > openMaxWindowDays {
			return map[string]any{"error": "days 必须在 1 到 30 之间"}, true, 0, ""
		}
		includeHistory := true
		if args.IncludeHistory != nil {
			includeHistory = *args.IncludeHistory
		}
		res, err := s.queryOpenAccountRouterStatusWithOptions(ctx, acct, days, includeHistory)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, 0, ""
		}
		return res, false, 0, ""

	case "batch_check_router_status":
		var args OpenBatchRouterStatusRequest
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "批量查询参数格式无效"}, true, 0, ""
		}
		res, errCode, errMsg, qErr := s.queryOpenBatchRouterStatus(ctx, args)
		if errCode != "" {
			return map[string]any{"error": errMsg}, true, 0, ""
		}
		if qErr != nil {
			return map[string]any{"error": qErr.Error()}, true, 0, ""
		}
		return res, false, 0, ""

	case "list_router_devices":
		var args struct {
			Verdict    string `json:"verdict"`
			Category   string `json:"category"`
			OnlineOnly *bool  `json:"online_only"`
			Days       int    `json:"days"`
			Q          string `json:"q"`
			Page       int    `json:"page"`
			Limit      int    `json:"limit"`
		}
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "列表筛选参数无效"}, true, 0, ""
		}
		onlineOnly := true
		if args.OnlineOnly != nil {
			onlineOnly = *args.OnlineOnly
		}
		days := args.Days
		if days <= 0 {
			days = openDefaultWindowDays
		}
		if days > openMaxWindowDays {
			days = openMaxWindowDays
		}
		page := args.Page
		if page <= 0 {
			page = 1
		}
		limit := args.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > 100 {
			limit = 100
		}
		res, err := s.queryOpenRouterList(ctx, strings.ToLower(strings.TrimSpace(args.Verdict)), strings.ToLower(strings.TrimSpace(args.Category)), onlineOnly, days, strings.TrimSpace(args.Q), page, limit)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, 0, ""
		}
		return res, false, 0, ""

	case "get_device_profile":
		var args struct {
			EndpointID string `json:"endpoint_id"`
			IP         string `json:"ip"`
			MAC        string `json:"mac"`
		}
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "参数格式无效"}, true, 0, ""
		}
		endpointID := strings.TrimSpace(args.EndpointID)
		if endpointID == "" && strings.TrimSpace(args.MAC) != "" {
			endpointID = normalizeMACForEndpointID(args.MAC)
		}
		if endpointID == "" && strings.TrimSpace(args.IP) != "" {
			ip, _, ok := normalizeOpenIP(args.IP)
			if !ok {
				return map[string]any{"error": "IP 地址无效"}, true, 0, ""
			}
			// 仅按精确在线快照定位终端，避免无谓触发 7 天历史路由器/共享表查询。
			onlineItem, found, _, err := s.lookupOpenOnlineIPExact(ctx, ip)
			if err != nil {
				return map[string]any{"error": "查询在线 IP 对应终端失败"}, true, 0, ""
			}
			if found {
				endpointID = strings.TrimSpace(onlineItem.EndpointID)
				if endpointID == "" && onlineItem.MAC != "" {
					endpointID = normalizeMACForEndpointID(onlineItem.MAC)
				}
			}
		}
		if endpointID == "" {
			return map[string]any{"error": "请提供 endpoint_id、mac 或当前在线 ip"}, true, 0, ""
		}
		reader, ok := s.reader.(store.InventoryTraceReader)
		if !ok || reader == nil {
			return map[string]any{"error": "终端台账索引暂不可用"}, true, 0, ""
		}
		detail, found, err := reader.GetDeviceInventoryDetail(ctx, endpointID)
		if err != nil {
			return map[string]any{"error": "查询终端档案失败"}, true, 0, ""
		}
		if !found {
			return map[string]any{"error": "未找到该终端档案: " + endpointID}, true, 0, ""
		}
		enrichEndpointProfileWithRouterEvidence(ctx, s.reader, endpointID, &detail.Profile)
		detail.Profile.DeviceNamesDisabled = os.Getenv("PROXY_SENTINEL_DEVICE_NAMES_DISABLED") == "true"
		return detail, false, 0, ""

	case "get_ip_shared_evidence":
		var args struct {
			IP    string `json:"ip"`
			Limit int    `json:"limit"`
		}
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "参数格式无效"}, true, 0, ""
		}
		ip, family, ok := normalizeOpenIP(args.IP)
		if !ok {
			return map[string]any{"error": "请提供合法的 IP 地址"}, true, 0, ""
		}
		limit := args.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > 50 {
			limit = 50
		}
		status, err := s.queryOpenIPRouterStatus(ctx, ip, family, openDefaultWindowDays)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, 0, ""
		}
		result := map[string]any{
			"ip":            ip,
			"router_status": status,
			"evidence":      []any{},
		}
		if s.reader != nil {
			if snap, err := s.reader.GetIPRisk(ctx, ip); err == nil && (snap.Score > 0 || snap.Summary != "") {
				result["risk_snapshot"] = snap
			} else if fb, ok := s.reader.(store.IPSharedRiskFallbackReader); ok && fb != nil {
				if fallbackSnap, fbFound, fbErr := fb.GetIPSharedRiskFallback(ctx, ip); fbErr == nil && fbFound {
					result["risk_snapshot"] = fallbackSnap
				}
			}
			if evList, err := s.reader.GetIPEvidence(ctx, ip, limit); err == nil && len(evList) > 0 {
				result["evidence"] = evList
			} else if fbEv, ok := s.reader.(store.IPEvidenceFallbackReader); ok && fbEv != nil {
				if fallbackEv, fbErr := fbEv.GetIPEvidenceFallback(ctx, ip, limit); fbErr == nil && len(fallbackEv) > 0 {
					result["evidence"] = fallbackEv
				}
			}
		}
		return result, false, 0, ""

	case "get_overview_summary":
		summary := map[string]any{
			"as_of": time.Now().UTC().Format(time.RFC3339Nano),
		}
		if reader, ok := s.reader.(store.OnlineIPReader); ok && reader != nil {
			if page, err := reader.ListOnlineIPs(ctx, store.OnlineIPQuery{Page: 1, Limit: 1}); err == nil {
				if page.AsOf != "" {
					summary["as_of"] = page.AsOf
				}
				summary["identity_connected"] = page.IdentityConnected
				summary["online_ips"] = page.Counts
			}
		}
		if s.behaviorAnomalies != nil {
			if ov, err := s.behaviorAnomalies.overview(ctx); err == nil {
				summary["behavior_anomalies"] = ov
			}
		}
		if opsSummary, err := s.operationsSummary(ctx); err == nil {
			summary["operations"] = opsSummary
		}
		return summary, false, 0, ""

	case "list_behavior_anomalies":
		if s.behaviorAnomalies == nil {
			return map[string]any{"items": []any{}, "total": 0, "page": 1, "limit": 20}, false, 0, ""
		}
		var args struct {
			Q        string `json:"q"`
			Category string `json:"category"`
			Severity string `json:"severity"`
			Status   string `json:"status"`
			Page     int    `json:"page"`
			Limit    int    `json:"limit"`
		}
		if err := decodeMCPArgs(rawArgs, &args); err != nil {
			return map[string]any{"error": "参数格式无效"}, true, 0, ""
		}
		page := args.Page
		if page <= 0 {
			page = 1
		}
		limit := args.Limit
		if limit <= 0 {
			limit = 20
		}
		if limit > 50 {
			limit = 50
		}
		resp, err := s.behaviorAnomalies.listFindings(ctx, strings.TrimSpace(args.Category), strings.TrimSpace(args.Severity), strings.TrimSpace(args.Status), "", strings.TrimSpace(args.Q), page, limit)
		if err != nil {
			return map[string]any{"error": "查询异常上网行为失败"}, true, 0, ""
		}
		return resp, false, 0, ""

	case "list_violation_cases":
		var args struct {
			AccountID string `json:"account_id"`
		}
		_ = decodeMCPArgs(rawArgs, &args)
		res, status, errCode, errMsg := s.queryViolationCases(ctx, args.AccountID, "", 20)
		if status >= 400 {
			return map[string]any{"error": map[string]string{"code": errCode, "message": errMsg}}, true, 0, ""
		}
		return res, false, 0, ""

	case "get_violation_case":
		var args struct {
			CaseID string `json:"case_id"`
		}
		_ = decodeMCPArgs(rawArgs, &args)
		if args.CaseID == "" || strings.ContainsAny(args.CaseID, "/\\") {
			return map[string]any{"error": "案件编号无效"}, true, 0, ""
		}
		res, status, errCode, errMsg := s.queryViolationCaseByID(ctx, args.CaseID)
		if status >= 400 {
			return map[string]any{"error": map[string]string{"code": errCode, "message": errMsg}}, true, 0, ""
		}
		return res, false, 0, ""

	case "get_violation_timeline":
		var args struct {
			CaseID string `json:"case_id"`
		}
		_ = decodeMCPArgs(rawArgs, &args)
		if args.CaseID == "" || strings.ContainsAny(args.CaseID, "/\\") {
			return map[string]any{"error": "案件编号无效"}, true, 0, ""
		}
		res, status, errCode, errMsg := s.queryViolationTimeline(ctx, args.CaseID, 30)
		if status >= 400 {
			return map[string]any{"error": map[string]string{"code": errCode, "message": errMsg}}, true, 0, ""
		}
		return res, false, 0, ""

	case "list_violation_observations":
		var args struct {
			AccountID string `json:"account_id"`
		}
		_ = decodeMCPArgs(rawArgs, &args)
		res, status, errCode, errMsg := s.queryViolationObservations(ctx, args.AccountID, "", 20)
		if status >= 400 {
			return map[string]any{"error": map[string]string{"code": errCode, "message": errMsg}}, true, 0, ""
		}
		return res, false, 0, ""

	default:
		return nil, true, -32602, "unknown read-only tool"
	}
}
