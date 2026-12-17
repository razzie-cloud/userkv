// Package gatewayidentity verifies the access-gateway v4.public identity contract.
package gatewayidentity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"aidanwoods.dev/go-paseto"
	"github.com/google/uuid"
)

const Header = "X-Auth-Request-Token"

var errIdentity = errors.New("verified gateway identity required")

type publicKey struct {
	ID        string    `json:"kid"`
	PublicKey string    `json:"public_key"`
	NotBefore time.Time `json:"not_before"`
	ExpiresAt time.Time `json:"expires_at"`
}
type keySet struct {
	Issuer    string      `json:"issuer"`
	ExpiresAt time.Time   `json:"expires_at"`
	Keys      []publicKey `json:"keys"`
}
type verificationKey struct {
	key        paseto.V4AsymmetricPublicKey
	begin, end time.Time
}

type Verifier struct {
	mu                  sync.Mutex
	refreshMu           sync.Mutex
	failed              bool
	endpoint            string
	client              *http.Client
	now                 func() time.Time
	issuer              string
	keys                map[string]verificationKey
	expires, retryAfter time.Time
}

func ValidOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.Opaque != "" {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return !strings.ContainsAny(u.Hostname(), " *,\\%") && !strings.HasSuffix(u.Host, ":")
}

func ValidateURL(raw string) error {
	if !ValidOrigin(raw) {
		return errors.New("invalid gateway origin")
	}
	return nil
}

func New(ctx context.Context, gatewayURL string) (*Verifier, error) {
	if err := ValidateURL(gatewayURL); err != nil {
		return nil, err
	}
	v := &Verifier{endpoint: gatewayURL + "/.well-known/paseto-keys", now: time.Now,
		client: &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if err := v.refresh(ctx, v.now()); err != nil || !v.Ready() {
		return nil, ErrUnavailable
	}
	return v, nil
}

// Publish a validated snapshot only after discovery completes. Never replace usable keys with an
// invalid document or extend their lifetime when discovery fails.
func (v *Verifier) refresh(ctx context.Context, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.endpoint, nil)
	if err != nil {
		return errIdentity
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return errIdentity
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errIdentity
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
	if err != nil || len(b) > 16<<10 {
		return errIdentity
	}
	var doc keySet
	if json.Unmarshal(b, &doc) != nil || ValidateURL(doc.Issuer) != nil || !now.Before(doc.ExpiresAt) || len(doc.Keys) < 1 || len(doc.Keys) > 4 {
		return errIdentity
	}
	// The configured discovery origin is the trust anchor. Its issuer may be
	// the public auth origin while the fetch uses a private service address.
	if v.issuer != "" && doc.Issuer != v.issuer {
		return errIdentity
	}
	keys := make(map[string]verificationKey, len(doc.Keys))
	for _, item := range doc.Keys {
		key, err := paseto.NewV4AsymmetricPublicKeyFromHex(item.PublicKey)
		if err != nil {
			return errIdentity
		}
		sum := sha256.Sum256(key.ExportBytes())
		if item.ID != hex.EncodeToString(sum[:16]) || !item.NotBefore.Before(item.ExpiresAt) || item.ExpiresAt.Sub(item.NotBefore) > 24*time.Hour+2*time.Minute {
			return errIdentity
		}
		if _, duplicate := keys[item.ID]; duplicate {
			return errIdentity
		}
		keys[item.ID] = verificationKey{key, item.NotBefore, item.ExpiresAt}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.issuer, v.keys = doc.Issuer, keys
	v.expires = doc.ExpiresAt
	if limit := now.Add(5 * time.Minute); limit.Before(v.expires) {
		v.expires = limit
	}
	return nil
}

var ErrUnavailable = errors.New("gateway discovery unavailable")

type Identity struct{ User, App string }

// Serialize refreshes without blocking readers of usable cached keys.
func (v *Verifier) update(ctx context.Context) {
	if !v.refreshMu.TryLock() {
		return
	}
	defer v.refreshMu.Unlock()
	now := v.now()
	if now.Before(v.retryAfter) {
		return
	}
	err := v.refresh(ctx, now)
	v.retryAfter = v.now().Add(5 * time.Second)
	v.mu.Lock()
	v.failed = err != nil
	v.mu.Unlock()
}

func (v *Verifier) Ready() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	for _, k := range v.keys {
		if now.Before(v.expires) && !now.Before(k.begin) && now.Before(k.end) {
			return true
		}
	}
	return false
}

func (v *Verifier) Maintain(ctx context.Context) error {
	v.mu.Lock()
	due := !v.now().Add(time.Minute).Before(v.expires)
	v.mu.Unlock()
	if due || !v.Ready() {
		v.update(ctx)
	}
	if !v.Ready() {
		return ErrUnavailable
	}
	return nil
}

func (v *Verifier) Verify(r *http.Request) (Identity, error) {
	values := r.Header.Values(Header)
	if len(values) != 1 || len(values[0]) > 4096 || !strings.HasPrefix(values[0], "v4.public.") {
		return Identity{}, errIdentity
	}
	parser := paseto.NewParserWithoutExpiryCheck()
	footer, err := parser.UnsafeParseFooter(paseto.V4Public, values[0])
	if err != nil || len(footer) != 32 {
		return Identity{}, errIdentity
	}
	v.mu.Lock()
	now := v.now()
	key, ok := v.keys[string(footer)]
	if !now.Before(v.expires) || !ok {
		v.mu.Unlock()
		v.update(r.Context())
		v.mu.Lock()
		key, ok = v.keys[string(footer)]
	}
	now = v.now() // Discovery may have taken long enough for the assertion to expire.
	issuer, expires, failed := v.issuer, v.expires, v.failed
	v.mu.Unlock()
	if !now.Before(expires) || (!ok && failed) || !v.Ready() {
		return Identity{}, ErrUnavailable
	}
	if !ok || now.Before(key.begin) || !now.Before(key.end) {
		return Identity{}, errIdentity
	}
	parser.AddRule(paseto.IssuedBy(issuer), paseto.ValidAt(now))
	token, err := parser.ParseV4Public(key.key, values[0], nil)
	if err != nil {
		return Identity{}, errIdentity
	}
	iat, e1 := token.GetIssuedAt()
	nbf, e2 := token.GetNotBefore()
	exp, e3 := token.GetExpiration()
	if e1 != nil || e2 != nil || e3 != nil || now.Before(iat) || nbf.Before(iat) || !iat.Before(exp) || !now.Before(exp) || exp.Sub(iat) > time.Minute || iat.Before(key.begin) || exp.After(key.end) {
		return Identity{}, errIdentity
	}
	sub, e1 := token.GetSubject()
	id, e2 := uuid.Parse(sub)
	aud, e3 := token.GetAudience()
	method, e4 := token.GetString("method")
	uri, e5 := token.GetString("uri")
	if e1 != nil || e2 != nil || id == uuid.Nil || id.String() != sub || e3 != nil || !ValidOrigin(aud) || e4 != nil || method == "" || e5 != nil || !strings.HasPrefix(uri, "/") {
		return Identity{}, errIdentity
	}
	return Identity{sub, aud}, nil
}
