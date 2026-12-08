package main

import (
	"encoding/json"
)

// jsonRaw is a body that is already serialised JSON, so a --file policy is sent verbatim and
// the server, not the CLI, is the only validator of a PolicySpec.
type jsonRaw json.RawMessage

func (j jsonRaw) MarshalJSON() ([]byte, error) { return j, nil }

func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }
