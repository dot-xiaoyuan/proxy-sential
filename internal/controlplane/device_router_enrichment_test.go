package controlplane

import (
	"slices"
	"strings"
	"testing"

	"proxy-sentinel/internal/store"
)

func TestApplyRouterProtocolEvidenceLiftsConfidenceAndFillsBrandModel(t *testing.T) {
	ev := store.EndpointRouterEvidence{
		AssessmentID:      "c4a7d374668bac72d36fb8c56255dd70",
		Role:              "router",
		Status:            "candidate",
		Confidence:        35,
		Brand:             "TP-Link",
		Model:             "TL-WDR5666",
		Sources:           []string{"ssdp"},
		ProtocolConfirmed: true,
	}

	item := store.DeviceInventoryListItem{
		EndpointID:           "mac:f8:c9:03:8f:e5:ce",
		PrimaryMAC:           "f8:c9:03:8f:e5:ce",
		DeviceType:           "router",
		DeviceTypeConfidence: 0.40,
	}
	applyRouterProtocolEvidenceToListItem(&item, ev)
	if item.Brand != "TP-Link" || item.Model != "TL-WDR5666" || item.DeviceType != "router" {
		t.Fatalf("expected brand/model/type filled, got %+v", item)
	}
	if item.DeviceTypeConfidence != 0.85 || item.BrandConfidence != 0.85 || item.ModelConfidence != 0.85 {
		t.Fatalf("expected lifted 0.85 confidence, got type=%v brand=%v model=%v",
			item.DeviceTypeConfidence, item.BrandConfidence, item.ModelConfidence)
	}

	rec := store.EndpointDeviceInventory{
		EndpointID:            "mac:f8:c9:03:8f:e5:ce",
		PrimaryMAC:            "f8:c9:03:8f:e5:ce",
		DeviceType:            "router",
		DeviceTypeConfidence:  0.40,
		RecognitionConfidence: 0.65,
		RecognitionEvidence: []string{
			"IEEE OUI: TP-LINK TECHNOLOGIES CO.,LTD.",
			"网络设备类型缺少独立协议确认，按类型线索展示",
		},
	}
	applyRouterProtocolEvidenceToInventory(&rec, ev)
	if rec.Brand != "TP-Link" || rec.Model != "TL-WDR5666" || rec.DeviceTypeConfidence != 0.85 || rec.RecognitionConfidence != 0.85 {
		t.Fatalf("expected aligned inventory details, got %+v", rec)
	}
	for _, entry := range rec.RecognitionEvidence {
		if strings.Contains(entry, "缺少独立协议确认") {
			t.Fatalf("stale clue note must be removed, got %+v", rec.RecognitionEvidence)
		}
	}
	if !slices.Contains(rec.RecognitionEvidence, "路由协议确认（SSDP/UPnP）：TP-Link TL-WDR5666") {
		t.Fatalf("expected protocol confirmation note, got %+v", rec.RecognitionEvidence)
	}
}

func TestApplyRouterProtocolEvidenceTiersAndPreservesHigherConfidence(t *testing.T) {
	if got := routerProtocolLiftedConfidence(store.EndpointRouterEvidence{Status: "likely", Confidence: 70, ProtocolConfirmed: true}); got != 0.88 {
		t.Fatalf("expected likely floor 0.88, got %v", got)
	}
	if got := routerProtocolLiftedConfidence(store.EndpointRouterEvidence{Status: "confirmed", Confidence: 90, ProtocolConfirmed: true}); got != 0.95 {
		t.Fatalf("expected confirmed floor 0.95, got %v", got)
	}
	if got := routerProtocolLiftedConfidence(store.EndpointRouterEvidence{Status: "candidate", ProtocolConfirmed: true}); got != 0.75 {
		t.Fatalf("expected brandless candidate floor 0.75, got %v", got)
	}

	high := store.DeviceInventoryListItem{
		EndpointID:           "mac:00:11:22:33:44:55",
		DeviceType:           "router",
		DeviceTypeConfidence: 0.96,
		Brand:                "Huawei",
		BrandConfidence:      0.96,
		Model:                "AX3",
		ModelConfidence:      0.96,
	}
	applyRouterProtocolEvidenceToListItem(&high, store.EndpointRouterEvidence{
		Role: "router", Status: "likely", Confidence: 70, Brand: "Other", Model: "M1", ProtocolConfirmed: true,
	})
	if high.DeviceTypeConfidence != 0.96 || high.Brand != "Huawei" || high.Model != "AX3" {
		t.Fatalf("must preserve existing higher confidence & labels, got %+v", high)
	}
}
