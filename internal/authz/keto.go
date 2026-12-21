package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/infrashift/lantern/internal/assert"
)

const maxKetoBodyBytes = 64 << 10

// Tuple is one relation tuple of keto-cue: Namespace:Object#Relation for the
// subject set SubjectNamespace:SubjectObject.
type Tuple struct {
	Namespace        string
	Object           string
	Relation         string
	SubjectNamespace string
	SubjectObject    string
}

// Keto asks the read API of keto-cue.
type Keto struct {
	http *http.Client
	base string
}

// NewKeto returns a client for the read API at base. The client needs a timeout.
func NewKeto(base string, hc *http.Client) (*Keto, error) {
	if hc == nil || hc.Timeout <= 0 {
		return nil, errors.New("acp: the HTTP client needs a timeout")
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return nil, errors.New("acp: the keto-cue read URL must use http or https")
	}
	k := &Keto{http: hc, base: base}
	assert.That(k.http.Timeout > 0, "the HTTP client must have a timeout")
	assert.That(k.base != "", "the read URL must not be empty")
	return k, nil
}

// Check asks whether the tuple exists. The subject is a subject set with an
// empty relation, as each subject of ACP. keto-cue sends a refusal as status
// 403 with {"allowed":false}: that is a correct "no", not a fault.
func (k *Keto) Check(ctx context.Context, t Tuple) (allowed bool, err error) {
	assert.That(k != nil && ctx != nil, "client and context must not be nil")
	if t.Namespace == "" || t.Object == "" || t.Relation == "" || t.SubjectNamespace == "" || t.SubjectObject == "" {
		return false, errors.New("acp: a check needs each part of the tuple")
	}
	q := url.Values{
		"namespace": {t.Namespace}, "object": {t.Object}, "relation": {t.Relation},
		"subject_set.namespace": {t.SubjectNamespace}, "subject_set.object": {t.SubjectObject}, "subject_set.relation": {""},
	}
	assert.That(len(q) == 6, "a check of a subject set has six query parameters")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.base+"/relation-tuples/check?"+q.Encode(), http.NoBody)
	if err != nil {
		return false, err
	}
	resp, err := k.http.Do(req) //nolint:gosec // the URL comes from the operator configuration
	if err != nil {
		return false, fmt.Errorf("acp: keto check: %w", err)
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusForbidden {
		return false, fmt.Errorf("acp: keto check returned status %d", resp.StatusCode)
	}
	var out struct {
		Allowed *bool `json:"allowed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxKetoBodyBytes)).Decode(&out); err != nil || out.Allowed == nil {
		return false, fmt.Errorf("acp: the keto answer has no allowed field: %w", err)
	}
	return *out.Allowed && resp.StatusCode == http.StatusOK, nil
}
