package sharedaccess

import "strings"

// SignalCapability describes an abstract telemetry capability provided by a
// collector/source so detection rules never hardcode collector instance names.
type SignalCapability string

const (
	CapabilityDedicatedSynStack SignalCapability = "dedicated_syn_stack"
	CapabilityMirrorPacket      SignalCapability = "mirror_packet"
	CapabilityMirrorHandshake   SignalCapability = "mirror_handshake"
	CapabilityDeviceControl     SignalCapability = "device_control"
)

var defaultSourceCapabilities = map[string][]SignalCapability{
	"shared-syn-sidecar":    {CapabilityDedicatedSynStack, CapabilityMirrorPacket},
	"packet-sidecar":        {CapabilityMirrorPacket, CapabilityDeviceControl},
	"handshake-sidecar":     {CapabilityMirrorHandshake},
	"shared-device-signals": {CapabilityDeviceControl},
	"device-signals":        {CapabilityDeviceControl},
}

// HasCapability reports whether any source in the window advertises the given
// capability (either via known defaults or explicit "cap:<name>" capability tags).
func HasCapability(sources []string, capability SignalCapability) bool {
	explicitTag := "cap:" + string(capability)
	for _, raw := range sources {
		name := strings.TrimSpace(strings.ToLower(raw))
		if name == "" {
			continue
		}
		if name == explicitTag {
			return true
		}
		for _, capItem := range defaultSourceCapabilities[name] {
			if capItem == capability {
				return true
			}
		}
	}
	return false
}
