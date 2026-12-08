package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// jsonDuration decodes a Go duration as either a JSON number of nanoseconds or a duration
// string ("24h", "90s"), so a hand-written body and a Go client both work.
type jsonDuration struct{ time.Duration }

func (d *jsonDuration) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		v, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		d.Duration = v
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	d.Duration = time.Duration(n)
	return nil
}

func secondsToDuration(n int64) time.Duration { return time.Duration(n) * time.Second }

// queryInt reads an integer query parameter, zero when absent or unparsable. A bad value is
// not worth an error: page size clamps in the service layer anyway.
func queryInt(r *http.Request, name string) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return 0
	}
	return n
}

func queryBool(r *http.Request, name string) *bool {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return nil
	}
	return &b
}

func queryInt64(r *http.Request, name string) int64 {
	n, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func parseInt64(s string) (int64, error) { return strconv.ParseInt(s, 10, 64) }
