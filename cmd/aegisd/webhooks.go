package main

import (
	"context"
	"log/slog"

	"github.com/nextgridit-team/aegis-dns/internal/events"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
	"github.com/nextgridit-team/aegis-dns/internal/webhook"
)

// startWebhookEngine runs the delivery engine alongside the process. It returns immediately;
// the engine stops with ctx. The engine is deliberately not optional: every subscription is a
// standing promise, so it starts with the process and a failure to run is shouted without
// stopping it - management and the data plane do not depend on webhook delivery.
func startWebhookEngine(ctx context.Context, store *storage.Store, bus *events.Bus, logger *slog.Logger) {
	engine := &webhook.Engine{Store: store, Bus: bus, Log: logger}
	go func() {
		if err := engine.Run(ctx); err != nil {
			logger.Error("webhook engine stopped", "error", err)
		}
	}()
}
