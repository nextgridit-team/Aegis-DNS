package main

import (
	"io"

	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// adapterFor selects a streaming adapter for a feed's declared dialect. Registration refuses a
// dialect no parser accepts, so this is reached only for a shape the build reads or for a row
// stored by an earlier build under one of the historical aliases.
func adapterFor(feed storage.Feed, body io.Reader) (intelligence.Adapter, error) {
	return intelligence.NewByDialect(string(feed.Format), body, intelligence.Source{ID: feed.Name})
}
