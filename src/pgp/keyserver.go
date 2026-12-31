package pgp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/apimgr/ipgaze/src/common/httpretry"
	commonversion "github.com/apimgr/ipgaze/src/common/version"
	dbstore "github.com/apimgr/ipgaze/src/db"
	"github.com/apimgr/ipgaze/src/tor"
)

// keyserverTimeout bounds each individual keyserver HTTP request so a slow
// or unresponsive keyserver cannot hang key publication indefinitely.
const keyserverTimeout = 15 * time.Second

// PublishResult is the outcome of publishing a public key to one keyserver.
type PublishResult struct {
	Host string
	Err  error
}

// publishRetries and publishBackoff apply the shared retry policy to keyserver
// submissions. Tests can shrink them to keep retry cases fast.
var (
	publishRetries = 3
	publishBackoff = time.Second
)

// vksScheme is the URL scheme used for keyserver submission. Declared as a
// var so tests can point it at a local httptest.Server over plain HTTP;
// production code never reassigns it.
var vksScheme = "https"

// vksUploadRequest is the request body for the VKS-style HTTP submission API
// used by keys.openpgp.org, keyserver.ubuntu.com, and compatible keyservers.
type vksUploadRequest struct {
	Keytext string `json:"keytext"`
}

// Publish POSTs the public key to every host in keyservers (VKS-style
// submission endpoint), recording success per host into pgp_keypairs via
// RecordKeyserverPublish. Returns one PublishResult per keyserver.
func Publish(db *dbstore.Store, fingerprint, publicArmor string, keyservers []string) []PublishResult {
	return PublishContext(context.Background(), db, fingerprint, publicArmor, keyservers)
}

// PublishContext submits keys until ctx is cancelled and records successful hosts.
func PublishContext(ctx context.Context, db *dbstore.Store, fingerprint, publicArmor string, keyservers []string) []PublishResult {
	results := make([]PublishResult, 0, len(keyservers))
	for _, host := range keyservers {
		if err := ctx.Err(); err != nil {
			results = append(results, PublishResult{Host: host, Err: err})
			continue
		}
		err := publishOneContext(ctx, host, publicArmor)
		if err == nil {
			if dbErr := RecordKeyserverPublishContext(ctx, db, fingerprint, host, time.Now()); dbErr != nil {
				err = dbErr
			}
		}
		results = append(results, PublishResult{Host: host, Err: err})
	}
	return results
}

func publishOneContext(parent context.Context, host, publicArmor string) error {
	body, err := json.Marshal(vksUploadRequest{Keytext: publicArmor})
	if err != nil {
		return fmt.Errorf("pgp: encode upload request: %w", err)
	}

	url := fmt.Sprintf("%s://%s/vks/v1/upload", vksScheme, host)

	req, err := http.NewRequestWithContext(parent, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("pgp: build request for %s: %w", host, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", commonversion.ServerUserAgent())

	resp, err := httpretry.Do(parent, tor.NewHTTPClient(keyserverTimeout), req, publishRetries, publishBackoff, true)
	if err != nil {
		return fmt.Errorf("pgp: publish to %s: %w", host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("pgp: publish to %s: unexpected status %d", host, resp.StatusCode)
	}
	return nil
}
