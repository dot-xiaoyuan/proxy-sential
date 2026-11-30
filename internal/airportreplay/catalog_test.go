package airportreplay

import (
	"strings"
	"testing"
)

const sampleCatalogJSON = `{
  "version": "test-v1",
  "providers": [{"id":"test","name":"Test Airport","source":"fixture"}],
  "indicators": [
    {"id":"public", "provider_id":"test", "role":"website", "host":"Portal.Example.", "source":"public directory"},
    {"id":"relay", "provider_id":"test", "role":"node", "host":"Node.Example", "ip":"::ffff:192.0.2.1", "port":443, "transport":"TCP", "source":"approved sample", "valid_from":"2026-11-25T00:00:00Z", "valid_until":"2026-11-27T00:00:00Z", "dedicated":true}
  ]
}`

func TestLoadCatalogNormalizesExactIndicatorKeys(t *testing.T) {
	catalog, err := LoadCatalog(strings.NewReader(sampleCatalogJSON))
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Version != "test-v1" || len(catalog.Providers) != 1 || len(catalog.Indicators) != 2 {
		t.Fatalf("unexpected catalog %+v", catalog)
	}
	if got := catalog.Indicators[0]; got.Host != "portal.example" || got.Role != RoleWebsite || !got.ValidFrom.IsZero() {
		t.Fatalf("unexpected website indicator %+v", got)
	}
	if got := catalog.Indicators[1]; got.Host != "node.example" || got.IP != "192.0.2.1" || got.Transport != "tcp" || !got.Dedicated || got.Role != RoleNode {
		t.Fatalf("unexpected node indicator %+v", got)
	}
}

func TestLoadCatalogRejectsUnsafeIndicators(t *testing.T) {
	cases := map[string][2]string{
		"unspecified version": {`"test-v1"`, `" "`},
		"missing source":      {`"approved sample"`, `""`},
		"duplicate ID":        {`"id":"relay"`, `"id":"public"`},
		"unknown provider":    {`"provider_id":"test", "role":"node"`, `"provider_id":"other", "role":"node"`},
		"unknown role":        {`"role":"node"`, `"role":"official"`},
		"unknown field":       {`"dedicated":true`, `"dedicated":true, "from_feed":true`},
		"wildcard hostname":   {`"Portal.Example."`, `"*.example.org"`},
		"URL as hostname":     {`"Portal.Example."`, `"https://example.org"`},
		"IP as hostname":      {`"Portal.Example."`, `"192.0.2.1"`},
		"CIDR as node":        {`"::ffff:192.0.2.1"`, `"192.0.2.0/24"`},
		"scoped node IP":      {`"::ffff:192.0.2.1"`, `"fe80::1%en0"`},
		"node missing port":   {`"port":443, `, ``},
		"invalid port":        {`"port":443`, `"port":65536`},
		"invalid transport":   {`"TCP"`, `"QUIC"`},
		"node missing expiry": {`"valid_until":"2026-11-27T00:00:00Z", `, ``},
		"invalid bounds":      {`"2026-11-27T00:00:00Z"`, `"2026-11-25T00:00:00Z"`},
		"website with IP":     {`"host":"Portal.Example.",`, `"host":"Portal.Example.", "ip":"192.0.2.1",`},
	}
	for name, replace := range cases {
		t.Run(name, func(t *testing.T) {
			input := strings.Replace(sampleCatalogJSON, replace[0], replace[1], 1)
			if input == sampleCatalogJSON {
				t.Fatal("test did not mutate input")
			}
			if _, err := LoadCatalog(strings.NewReader(input)); err == nil {
				t.Fatal("invalid catalog was accepted")
			}
		})
	}
	if _, err := LoadCatalog(strings.NewReader(sampleCatalogJSON + " {}")); err == nil {
		t.Fatal("a trailing JSON document was accepted")
	}
}

func TestLoadCatalogAcceptsPublicOnlyProvider(t *testing.T) {
	input := `{"version":"public-v1","providers":[{"id":"test","name":"Test Airport","source":"directory"}],"indicators":[]}`
	catalog, err := LoadCatalog(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Providers) != 1 || len(catalog.Indicators) != 0 {
		t.Fatalf("unexpected public catalog %+v", catalog)
	}
}
