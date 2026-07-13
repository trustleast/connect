package connect

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const _DirectoryTTL = 30 * time.Second

type dirEntry struct {
	holderURL string
	expiresAt time.Time
}

// directory is a short-lived exact-match store for pubkey → holderURL,
// partitioned across nodes by HRW. A holder registers itself immediately
// on SSE connect; the entry expires well after the gossip filter propagates.
// It is only consulted on a filter miss, bridging the propagation window.
type directory struct {
	entries sync.Map // map[string]*dirEntry
}

func newDirectory(ctx context.Context) *directory {
	d := &directory{}
	go d.reap(ctx)
	return d
}

func (d *directory) set(pubkey, holderURL string) {
	d.entries.Store(pubkey, &dirEntry{
		holderURL: holderURL,
		expiresAt: time.Now().Add(_DirectoryTTL),
	})
}

func (d *directory) get(pubkey string) (string, bool) {
	v, ok := d.entries.Load(pubkey)
	if !ok {
		return "", false
	}
	e := v.(*dirEntry)
	if time.Now().After(e.expiresAt) {
		d.entries.Delete(pubkey)
		return "", false
	}
	return e.holderURL, true
}

// deleteIfHolder removes the entry only when holderURL matches the stored value,
// preventing a stale invalidation from clobbering a newer registration written
// by a reconnecting client on a different node.
func (d *directory) deleteIfHolder(pubkey, holderURL string) {
	if v, ok := d.entries.Load(pubkey); ok {
		if v.(*dirEntry).holderURL == holderURL {
			d.entries.Delete(pubkey)
		}
	}
}

func (d *directory) reap(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			now := time.Now()
			d.entries.Range(func(k, v any) bool {
				if now.After(v.(*dirEntry).expiresAt) {
					d.entries.Delete(k)
				}
				return true
			})
		}
	}
}

// serveHTTP handles directory registration for this node's shard.
// The pubkey has already been validated and extracted by the gossip router.
// POST /directory/{pubkey} (proxy-through) is handled separately in gossip.
//
//	PUT /directory/{pubkey}  body = holderURL — register/refresh
func (d *directory) serveHTTP(w http.ResponseWriter, r *http.Request, pubkey string) {
	switch r.Method {
	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, 256))
		if err != nil || len(body) == 0 {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		d.set(pubkey, strings.TrimSpace(string(body)))
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
