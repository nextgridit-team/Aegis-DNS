package app

import (
	"context"
	"strconv"
)

// HealthService answers the two questions a supervisor and an orchestrator ask, which are
// not the same question.
type HealthService interface {
	// Healthz [scope: none] reports that the process is serving. It is cheap and reads
	// nothing: a failing dependency must not get the process killed and restarted.
	Healthz(ctx context.Context) Health
	// Readyz [scope: none] reports that this process can actually do its job: the store is
	// migrated, a token can be issued, and a generation is loadable.
	Readyz(ctx context.Context) (Readiness, error)
}

// Health is the liveness payload.
type Health struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Version string `json:"version"`
}

// Readiness is the readiness payload. Checks is ordered and each dependency names its own
// state so a failing probe says which one failed.
type Readiness struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

type healthService struct{ base }

const serviceName = "aegisd"

// Version is stamped at link time; empty means a development build.
var Version = "dev"

func (s *healthService) Healthz(ctx context.Context) Health {
	return Health{Status: "ok", Service: serviceName, Version: Version}
}

// Readyz checks the three things a management plane needs before it can accept work. Any
// failure returns CodeUnavailable naming every failed check, not just the first: an operator
// debugging a cold start wants the whole picture in one response.
func (s *healthService) Readyz(ctx context.Context) (Readiness, error) {
	out := Readiness{Status: "ready", Checks: map[string]string{}}
	var failed []string

	version, err := s.deps.System.SchemaVersion(ctx)
	if err != nil || version <= 0 {
		out.Checks["store_migrated"] = "no: " + errText(err, "schema version is zero")
		failed = append(failed, "store_migrated")
	} else {
		out.Checks["store_migrated"] = "ok: schema " + strconv.FormatInt(version, 10)
	}

	if err := s.deps.System.Writable(ctx); err != nil {
		out.Checks["token_issuable"] = "no: " + err.Error()
		failed = append(failed, "token_issuable")
	} else if _, err := s.deps.System.CountTokens(ctx); err != nil {
		out.Checks["token_issuable"] = "no: " + err.Error()
		failed = append(failed, "token_issuable")
	} else {
		out.Checks["token_issuable"] = "ok"
	}

	gen, err := s.deps.Publisher.LatestGeneration(ctx)
	if err != nil || gen.Generation == 0 {
		out.Checks["generation_loadable"] = "no: " + errText(err, "no generation has been published")
		failed = append(failed, "generation_loadable")
	} else {
		out.Checks["generation_loadable"] = "ok: generation " + strconv.FormatUint(gen.Generation, 10)
	}

	if s.deps.Engine != nil {
		if s.deps.Engine.Ready() {
			out.Checks["engine"] = "ok"
		} else {
			out.Checks["engine"] = "no: no compiled set is enforcing"
			failed = append(failed, "engine")
		}
	}

	if len(failed) > 0 {
		out.Status = "not_ready"
		return out, Unavailable("not ready: " + joinComma(failed))
	}
	return out, nil
}

func errText(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

func joinComma(items []string) string {
	out := ""
	for i, s := range items {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
