package api

import (
	"net/http"
	"time"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// feedBody is the authoring body for a feed. refresh_every accepts a duration string
// ("24h") or nanoseconds, mirroring the CLI's flag syntax.
type feedBody struct {
	Name         string       `json:"name"`
	URL          string       `json:"url"`
	Dialect      string       `json:"dialect,omitempty"`
	Category     string       `json:"category,omitempty"`
	Enabled      *bool        `json:"enabled,omitempty"`
	RefreshEvery jsonDuration `json:"refresh_every,omitempty"`
	License      string       `json:"license,omitempty"`
	TermsURL     string       `json:"terms_url,omitempty"`
	AckBy        string       `json:"ack_by,omitempty"`
	AckAt        time.Time    `json:"ack_at,omitempty"`
}

func (s *Server) handleListFeeds(w http.ResponseWriter, r *http.Request) {
	page, err := s.Services.Intelligence.ListFeeds(r.Context(), app.FeedFilter{
		Enabled:  queryBool(r, "enabled"),
		Category: r.URL.Query().Get("category"),
		Cursor:   r.URL.Query().Get("cursor"),
		Limit:    queryInt(r, "limit"),
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleGetFeed(w http.ResponseWriter, r *http.Request) {
	feed, err := s.Services.Intelligence.GetFeed(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, feed)
}

func (s *Server) handleCreateFeed(w http.ResponseWriter, r *http.Request) {
	var body feedBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	feed, err := s.Services.Intelligence.CreateFeed(r.Context(), app.FeedSpec{
		Name:         body.Name,
		URL:          body.URL,
		Dialect:      body.Dialect,
		Category:     body.Category,
		Enabled:      body.Enabled,
		RefreshEvery: body.RefreshEvery.Duration,
		License:      body.License,
		TermsURL:     body.TermsURL,
		AckBy:        body.AckBy,
		AckAt:        body.AckAt,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/feeds/"+feed.ID)
	writeJSON(w, http.StatusCreated, feed)
}

func (s *Server) handleDeleteFeed(w http.ResponseWriter, r *http.Request) {
	if err := s.Services.Intelligence.DeleteFeed(r.Context(), pathID(r)); err != nil {
		writeProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSyncFeed(w http.ResponseWriter, r *http.Request) {
	report, err := s.Services.Intelligence.SyncFeed(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleSyncAll(w http.ResponseWriter, r *http.Request) {
	report, err := s.Services.Intelligence.SyncAll(r.Context())
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handlePublish(w http.ResponseWriter, r *http.Request) {
	res, err := s.Services.Intelligence.Publish(r.Context())
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePublishStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.Services.Intelligence.PublishStatus(r.Context())
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// revertBody is the ruleset revert body. Reverting replaces what the engine enforces, so it
// requires the same explicit confirmation as any other destructive call (M3.5 criterion 5).
type revertBody struct {
	Generation uint64 `json:"generation"`
	Confirm    bool   `json:"confirm"`
}

func (s *Server) handleRevertRuleset(w http.ResponseWriter, r *http.Request) {
	var body revertBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	if !body.Confirm {
		writeProblem(w, r, app.Invalid("confirm", "set confirm=true to replace the enforced generation; dry-run it with GET /api/v1/publish"))
		return
	}
	if body.Generation == 0 {
		writeProblem(w, r, app.Invalid("generation", "generation is required"))
		return
	}
	res, err := s.Services.Policies.RevertRuleset(r.Context(), body.Generation)
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
