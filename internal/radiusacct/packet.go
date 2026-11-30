package radiusacct

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	CodeAccountingRequest  = 4
	CodeAccountingResponse = 5

	AttrUserName          = 1
	AttrNASIPAddress      = 4
	AttrFramedIPAddress   = 8
	AttrClass             = 25
	AttrCalledStationID   = 30
	AttrCallingStationID  = 31
	AttrAcctStatusType    = 40
	AttrAcctSessionID     = 44
	AttrEventTimestamp    = 55
	AttrNASPortID         = 87
	AttrFramedIPv6Prefix  = 97
	AttrFramedIPv6Address = 168

	StatusStart         = 1
	StatusStop          = 2
	StatusInterimUpdate = 3
)

var (
	ErrMalformedPacket      = errors.New("malformed radius accounting packet")
	ErrUnsupportedCode      = errors.New("unsupported radius packet code")
	ErrInvalidAuthenticator = errors.New("invalid radius request authenticator")
	vlanIDPattern           = regexp.MustCompile(`(?i)\bvlan(?:id)?\s*[:=]\s*([0-9]{1,4})\b`)
)

// AccountingPacket 表示解析后的 RFC 2866 RADIUS Accounting-Request 报文。
type AccountingPacket struct {
	Code            byte
	Identifier      byte
	Authenticator   [16]byte
	StatusType      uint32
	UserName        string
	SessionID       string
	IPv4            string
	IPv6            string
	MAC             string
	NASIP           string
	NASPortID       string
	CalledStationID string
	VLAN            string
	Class           string
	EventTimestamp  time.Time
}

// ParseAccountingRequest 解析标准 RFC 2866 Accounting-Request 报文。
// 当 secret 非空时严格校验 Request Authenticator；当 secret 为空时仅校验报文结构。
func ParseAccountingRequest(raw []byte, secret string) (AccountingPacket, error) {
	if len(raw) < 20 {
		return AccountingPacket{}, ErrMalformedPacket
	}
	code := raw[0]
	if code != CodeAccountingRequest {
		return AccountingPacket{}, ErrUnsupportedCode
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < 20 || length > len(raw) {
		return AccountingPacket{}, ErrMalformedPacket
	}
	packetBytes := raw[:length]
	var auth [16]byte
	copy(auth[:], packetBytes[4:20])

	if secret != "" {
		h := md5.New()
		h.Write(packetBytes[:4])
		var zero [16]byte
		h.Write(zero[:])
		h.Write(packetBytes[20:])
		h.Write([]byte(secret))
		if string(h.Sum(nil)) != string(auth[:]) {
			return AccountingPacket{}, ErrInvalidAuthenticator
		}
	}

	pkt := AccountingPacket{
		Code:          code,
		Identifier:    packetBytes[1],
		Authenticator: auth,
	}

	offset := 20
	for offset < length {
		if offset+2 > length {
			return AccountingPacket{}, ErrMalformedPacket
		}
		attrType := packetBytes[offset]
		attrLen := int(packetBytes[offset+1])
		if attrLen < 2 || offset+attrLen > length {
			return AccountingPacket{}, ErrMalformedPacket
		}
		val := packetBytes[offset+2 : offset+attrLen]
		offset += attrLen

		switch attrType {
		case AttrUserName:
			pkt.UserName = strings.TrimSpace(string(val))
		case AttrAcctSessionID:
			pkt.SessionID = strings.TrimSpace(string(val))
		case AttrAcctStatusType:
			if len(val) == 4 {
				pkt.StatusType = binary.BigEndian.Uint32(val)
			}
		case AttrFramedIPAddress:
			if len(val) == 4 {
				addr := netip.AddrFrom4([4]byte{val[0], val[1], val[2], val[3]})
				if !addr.IsUnspecified() && !addr.IsMulticast() {
					pkt.IPv4 = addr.String()
				}
			}
		case AttrNASIPAddress:
			if len(val) == 4 {
				addr := netip.AddrFrom4([4]byte{val[0], val[1], val[2], val[3]})
				if !addr.IsUnspecified() {
					pkt.NASIP = addr.String()
				}
			}
		case AttrFramedIPv6Address:
			if len(val) == 16 {
				var b [16]byte
				copy(b[:], val)
				addr := netip.AddrFrom16(b).Unmap()
				if !addr.IsUnspecified() && !addr.IsMulticast() {
					pkt.IPv6 = addr.String()
				}
			}
		case AttrFramedIPv6Prefix:
			// RFC 3162: 1 字节保留 + 1 字节前缀长度 + 最多 16 字节前缀。仅当 /128 完整主机地址且尚无 IPv6 时提取。
			if len(val) >= 2 && val[1] == 128 && len(val) == 18 && pkt.IPv6 == "" {
				var b [16]byte
				copy(b[:], val[2:18])
				addr := netip.AddrFrom16(b).Unmap()
				if !addr.IsUnspecified() && !addr.IsMulticast() {
					pkt.IPv6 = addr.String()
				}
			}
		case AttrCallingStationID:
			pkt.MAC = normalizeMAC(string(val))
		case AttrCalledStationID:
			pkt.CalledStationID = strings.TrimSpace(string(val))
		case AttrNASPortID:
			pkt.NASPortID = strings.TrimSpace(string(val))
			if pkt.VLAN == "" {
				if match := vlanIDPattern.FindStringSubmatch(pkt.NASPortID); len(match) == 2 {
					pkt.VLAN = match[1]
				}
			}
		case AttrClass:
			pkt.Class = strings.TrimSpace(string(val))
		case AttrEventTimestamp:
			if len(val) == 4 {
				sec := int64(binary.BigEndian.Uint32(val))
				if sec > 0 {
					pkt.EventTimestamp = time.Unix(sec, 0).UTC()
				}
			}
		}
	}
	return pkt, nil
}

// BuildAccountingResponse 构造标准 20 字节 RADIUS Accounting-Response（RFC 2866 §3）。
func BuildAccountingResponse(req AccountingPacket, secret string) []byte {
	resp := make([]byte, 20)
	resp[0] = CodeAccountingResponse
	resp[1] = req.Identifier
	binary.BigEndian.PutUint16(resp[2:4], 20)
	h := md5.New()
	h.Write(resp[:4])
	h.Write(req.Authenticator[:])
	h.Write([]byte(secret))
	copy(resp[4:20], h.Sum(nil))
	return resp
}

// IdentityRecords 将解析后的 RADIUS 审计报文适配为系统标准身份事件记录。
// 若报文同时携带 IPv4 与 IPv6（双栈），会拆分为两条共享同一 session_id 的标准记录。
// 对 Accounting-On / Accounting-Off 等非用户会话状态返回 nil, nil 安全忽略。
func (p AccountingPacket) IdentityRecords(instanceID string, now time.Time) ([]map[string]string, error) {
	var action string
	switch p.StatusType {
	case StatusStart:
		action = "login"
	case StatusInterimUpdate:
		action = "heartbeat"
	case StatusStop:
		action = "logout"
	default:
		return nil, nil
	}
	if p.UserName == "" || p.SessionID == "" {
		return nil, fmt.Errorf("radius accounting packet requires user_name and acct_session_id")
	}
	addrs := make([]string, 0, 2)
	if p.IPv4 != "" {
		addrs = append(addrs, p.IPv4)
	}
	if p.IPv6 != "" && p.IPv6 != p.IPv4 {
		addrs = append(addrs, p.IPv6)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("radius accounting packet has no usable ip address")
	}
	ts := now.UTC()
	if !p.EventTimestamp.IsZero() && !p.EventTimestamp.After(ts.Add(5*time.Minute)) && !p.EventTimestamp.Before(ts.Add(-24*time.Hour)) {
		ts = p.EventTimestamp
	}
	sessionID := p.SessionID
	if trimmed := strings.TrimSpace(instanceID); trimmed != "" {
		sessionID = trimmed + ":" + p.SessionID
	}
	out := make([]map[string]string, 0, len(addrs))
	for _, ip := range addrs {
		record := map[string]string{
			"timestamp":           ts.Format(time.RFC3339Nano),
			"action":              action,
			"account_id":          p.UserName,
			"ip":                  ip,
			"session_id":          sessionID,
			"source_session_id":   p.SessionID,
			"entity_role":         "endpoint",
			"identity_confidence": "0.95",
			"origin":              "radius_audit",
		}
		if p.MAC != "" {
			record["mac"] = p.MAC
		}
		if p.NASIP != "" {
			record["nas_ip"] = p.NASIP
		}
		if p.NASPortID != "" {
			record["nas_port_id"] = p.NASPortID
		}
		if p.CalledStationID != "" {
			record["access_id"] = p.CalledStationID
		}
		if p.VLAN != "" {
			record["vlan"] = p.VLAN
		}
		if p.Class != "" {
			record["class_name"] = p.Class
		}
		out = append(out, record)
	}
	return out, nil
}

func normalizeMAC(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if hw, err := net.ParseMAC(trimmed); err == nil {
		return hw.String()
	}
	// 兼容 12 位无分隔符十六进制 MAC（如 024efd28db2c）
	compact := strings.ToLower(strings.NewReplacer("-", "", ":", "", ".", "").Replace(trimmed))
	if len(compact) == 12 {
		formatted := fmt.Sprintf("%s:%s:%s:%s:%s:%s", compact[0:2], compact[2:4], compact[4:6], compact[6:8], compact[8:10], compact[10:12])
		if hw, err := net.ParseMAC(formatted); err == nil {
			return hw.String()
		}
	}
	return ""
}
