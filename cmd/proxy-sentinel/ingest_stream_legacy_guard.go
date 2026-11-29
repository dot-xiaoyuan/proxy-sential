package main

import "proxy-sentinel/internal/realtime"

func filterLegacyStreamOwnedSources(sensor string, sources []realtime.Source, owners map[string]string) ([]realtime.Source, []realtime.Source, error) {
	return realtime.FilterLegacyStreamOwnedSources(sensor, sources, owners)
}
