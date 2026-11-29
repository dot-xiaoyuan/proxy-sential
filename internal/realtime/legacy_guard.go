package realtime

import (
	"errors"
	"fmt"
)

// FilterLegacyStreamOwnedSources partitions configured sources into legacy sources
// still handled by the old path and stream sources already transferred to the
// current sensor, rejecting any source owned by a different sensor.
func FilterLegacyStreamOwnedSources(sensor string, sources []Source, owners map[string]string) ([]Source, []Source, error) {
	if sensor == "" {
		return nil, nil, errors.New("legacy source guard needs a sensor")
	}
	legacy := make([]Source, 0, len(sources))
	transferred := make([]Source, 0)
	for _, source := range sources {
		owner := owners[source.Kind+"\x00"+source.Path]
		if owner == "" {
			legacy = append(legacy, source)
			continue
		}
		if owner != sensor {
			return nil, nil, fmt.Errorf("active stream source %s at %s belongs to another sensor", source.Kind, source.Path)
		}
		transferred = append(transferred, source)
	}
	return legacy, transferred, nil
}
