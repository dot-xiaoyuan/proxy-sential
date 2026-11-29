//go:build !linux && !darwin

package ingest

import (
	"os"
	"time"
)

// FileBirthTime reports false on platforms without reliable file birth timestamps.
func FileBirthTime(_ *os.File) (time.Time, bool) { return time.Time{}, false }
