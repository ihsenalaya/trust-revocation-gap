package controller

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

type evidenceHint32 struct{ endpoint, digest string }
type hintClient32 interface {
	Do(*http.Request) (*http.Response, error)
}

// Existing successful verified collection supplies the endpoint and public
// evidence digest. A changed response only advances the next full step.
// The ordinary interval (including error backoff) is an absolute upper bound.
func (h evidenceHint32) wait(ctx context.Context, d time.Duration, client hintClient32, image string) {
	w, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	if client != nil && h.endpoint != "" && len(h.digest) == 64 {
		req, e := http.NewRequestWithContext(w, "GET", h.endpoint+"/evidence/"+url.PathEscape(image), nil)
		if e == nil {
			req.Header.Set("X-Trg32-After", h.digest)
			// An unchanged or failed watch falls through to the original periodic scan.
			if r, e := client.Do(req); e == nil {
				r.Body.Close()
				if r.StatusCode == http.StatusNoContent {
					return
				}
			}
		}
	}
	<-w.Done()
}
