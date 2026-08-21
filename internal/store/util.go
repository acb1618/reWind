package store

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/rewind-project/rewind/internal/model"
)

// rfc3339 is the timestamp format used for every TEXT timestamp column
// in the SQLite index, matching the canonical encoding's convention.
const rfc3339 = time.RFC3339

func marshalAttrs(attrs model.Attrs) (string, error) {
	b, err := json.Marshal(map[string]string(attrs))
	if err != nil {
		return "", fmt.Errorf("store: marshal attrs: %w", err)
	}
	return string(b), nil
}
