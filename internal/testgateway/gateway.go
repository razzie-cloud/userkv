// Package testgateway issues in-memory fixtures matching Access Gateway's signIdentity.
package testgateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"aidanwoods.dev/go-paseto"
)

const Issuer = "https://auth.example.org"

type Gateway struct {
	URL  string
	Down atomic.Bool
	key  atomic.Pointer[paseto.V4AsymmetricSecretKey]
	now  atomic.Int64
}

func (g *Gateway) Now() time.Time { return time.Unix(g.now.Load(), 0).UTC() }

func (g *Gateway) Advance(d time.Duration) { g.now.Add(int64(d / time.Second)) }

func (g *Gateway) Rotate() { k := paseto.NewV4AsymmetricSecretKey(); g.key.Store(&k) }

func kid(key paseto.V4AsymmetricPublicKey) string {
	sum := sha256.Sum256(key.ExportBytes())
	return hex.EncodeToString(sum[:16])
}

func New(t *testing.T) *Gateway {
	g := new(Gateway)
	g.now.Store(time.Now().Unix())
	g.Rotate()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.Down.Load() || r.URL.Path != "/.well-known/paseto-keys" {
			w.WriteHeader(503)
			return
		}
		pub := g.key.Load().Public()
		now := g.Now()
		json.NewEncoder(w).Encode(map[string]any{"issuer": Issuer, "expires_at": now.Add(5 * time.Minute), "keys": []any{map[string]any{"kid": kid(pub), "public_key": pub.ExportHex(), "not_before": now.Add(-time.Hour), "expires_at": now.Add(time.Hour)}}})
	}))
	t.Cleanup(srv.Close)
	g.URL = srv.URL
	return g
}

func (g *Gateway) Token(user, app string, edit ...func(*paseto.Token)) string {
	k := g.key.Load()
	token := paseto.NewToken()
	token.SetIssuer(Issuer)
	token.SetSubject(user)
	token.SetAudience(app)
	token.SetString("method", "GET")
	token.SetString("uri", "/original")
	token.SetString("name", "Alice")
	token.Set("admin", true)
	token.SetIssuedAt(g.Now())
	token.SetNotBefore(g.Now())
	token.SetExpiration(g.Now().Add(time.Minute))
	token.SetFooter([]byte(kid(k.Public())))
	for _, f := range edit {
		f(&token)
	}
	return token.V4Sign(*k, nil)
}
