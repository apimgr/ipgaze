package run

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/apimgr/ipgaze/src/blocklist"
	"github.com/apimgr/ipgaze/src/geoip"
)

const (
	blocklistSummaryTTL = time.Hour
	geoIPInfoTTL        = 7 * 24 * time.Hour
)

type cacheSetter interface {
	Set(context.Context, string, []byte, time.Duration) error
}

type geoIPInfoProvider interface {
	GetDatabaseInfo() []geoip.DatabaseInfo
}

func warmDerivedCache(ctx context.Context, backend cacheSetter, lookup *blocklist.Lookup, geoManager geoIPInfoProvider) {
	if backend == nil {
		return
	}
	if lookup != nil {
		writeCacheMetadata(ctx, backend, "security:blocklist", lookup.Summary(), blocklistSummaryTTL)
	}
	if geoManager != nil {
		payload := struct {
			Databases []geoip.DatabaseInfo `json:"databases"`
		}{Databases: geoManager.GetDatabaseInfo()}
		writeCacheMetadata(ctx, backend, "geoip:info", payload, geoIPInfoTTL)
	}
}

func writeCacheMetadata(ctx context.Context, backend cacheSetter, key string, value any, ttl time.Duration) {
	data, err := json.Marshal(value)
	if err != nil {
		log.Printf("cache warm %s: encode metadata: %v", key, err)
		return
	}
	if err := backend.Set(ctx, key, data, ttl); err != nil {
		log.Printf("cache warm %s: write metadata: %v", key, err)
	}
}
