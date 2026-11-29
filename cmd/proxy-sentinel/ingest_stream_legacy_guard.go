package main

import (
	"os"
	"time"

	"proxy-sentinel/internal/ingest"
	"proxy-sentinel/internal/realtime"
)

func fileBirthTime(f *os.File) (time.Time, bool) {
	return ingest.FileBirthTime(f)
}

func filterLegacyStreamOwnedSources(sensor string, sources []realtime.Source, owners map[string]string) ([]realtime.Source, []realtime.Source, error) {
	return realtime.FilterLegacyStreamOwnedSources(sensor, sources, owners)
}
