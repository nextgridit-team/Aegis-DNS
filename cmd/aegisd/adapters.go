package main

import (
	"fmt"
	"io"

	"github.com/nextgridit-team/aegis-dns/internal/intelligence"
	"github.com/nextgridit-team/aegis-dns/internal/storage"
)

// adapterFor selects a streaming adapter for a feed's declared dialect. "auto" means hosts,
// the most common shape; an unknown dialect is refused rather than guessed, so a typo in a
// registration is visible on the first sync instead of silently importing nothing.
func adapterFor(feed storage.Feed, body io.Reader) (intelligence.Adapter, error) {
	src := intelligence.Source{ID: feed.Name, Serial: ""}
	switch string(feed.Format) {
	case "", "hosts":
		return intelligence.NewHosts(body, src), nil
	case "adblock", "adblockplus":
		return intelligence.NewAdblock(body, src), nil
	case "rpz":
		return intelligence.NewRPZ(body, src), nil
	default:
		return nil, fmt.Errorf("feed %q declares dialect %q, which this build cannot parse", feed.Name, feed.Format)
	}
}
