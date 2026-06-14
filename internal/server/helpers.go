package server

import (
	"encoding/json"
	"errors"
	"fmt"
)

var (
	errEmpty     = errors.New("path is empty")
	errTraversal = errors.New("path must not contain '..'")
	errSlash     = errors.New("path must not begin or end with '/'")
	errCharset   = errors.New("path contains characters outside [a-zA-Z0-9_/.-]")
)

// stringifyFields coerces arbitrary JSON values to the string field values the
// KV-v2 contract requires. Numbers, bools, and JSON objects/arrays are rendered
// to their compact JSON representation (e.g. 5432 -> "5432", true -> "true").
func stringifyFields(in map[string]any) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = stringify(v)
	}
	return out
}

func stringify(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(v)
		}
		return string(b)
	}
}
