package api

import (
	"net/http"

	"github.com/nextgridit-team/aegis-dns/internal/app"
)

// webhookBody is the authoring body for a subscription.
type webhookBody struct {
	URL                 string   `json:"url"`
	EventTypes          []string `json:"event_types"`
	IncludeClientData   bool     `json:"include_client_data"`
	AllowPrivateAddress bool     `json:"allow_private_addresses"`
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	page, err := s.Services.Webhooks.ListWebhooks(r.Context(), app.WebhookFilter{
		Cursor: r.URL.Query().Get("cursor"),
		Limit:  queryInt(r, "limit"),
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request) {
	hook, err := s.Services.Webhooks.GetWebhook(r.Context(), pathID(r))
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, hook)
}

// handleCreateWebhook is the one response that carries the signing secret. It is deliberately
// not marked idempotent at the route level: the replay cache stores response bodies, and a
// secret that is meant to cross the wire once should not take a second residence in it. An
// operator who loses the secret to a dropped response deletes and re-registers the endpoint.
func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var body webhookBody
	if err := decode(r, &body); err != nil {
		writeProblem(w, r, err)
		return
	}
	created, err := s.Services.Webhooks.CreateWebhook(r.Context(), app.WebhookSpec{
		URL:                 body.URL,
		EventTypes:          body.EventTypes,
		IncludeClientData:   body.IncludeClientData,
		AllowPrivateAddress: body.AllowPrivateAddress,
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/webhooks/"+created.ID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	if err := s.Services.Webhooks.DeleteWebhook(r.Context(), pathID(r)); err != nil {
		writeProblem(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	page, err := s.Services.Webhooks.ListWebhookDeliveries(r.Context(), pathID(r), app.WebhookDeliveryFilter{
		State:  r.URL.Query().Get("state"),
		Cursor: r.URL.Query().Get("cursor"),
		Limit:  queryInt(r, "limit"),
	})
	if err != nil {
		writeProblem(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}
