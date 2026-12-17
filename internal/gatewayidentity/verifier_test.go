package gatewayidentity

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"aidanwoods.dev/go-paseto"
	"github.com/google/uuid"
	"github.com/razzie-cloud/userkv/internal/testgateway"
)

func TestVerificationAndIdleRecovery(t *testing.T) {
	g := testgateway.New(t)
	v, err := New(t.Context(), g.URL)
	if err != nil {
		t.Fatal(err)
	}
	v.now = g.Now
	user, app := uuid.NewString(), "https://files.example.org"
	verify := func(want error, tokens ...string) {
		t.Helper()
		r := httptest.NewRequest("PUT", "/v1/kv/a", nil)
		for _, tok := range tokens {
			r.Header.Add(Header, tok)
		}
		id, err := v.Verify(r)
		if !errors.Is(err, want) || err == nil && id != (Identity{user, app}) {
			t.Fatalf("got %v %v want %v", id, err, want)
		}
	}
	valid := g.Token(user, app)
	verify(nil, valid)
	verify(errIdentity)
	verify(errIdentity, valid, valid)
	verify(errIdentity, "invalid")
	verify(errIdentity, g.Token("invalid", app))
	verify(errIdentity, g.Token(user, app+"/"))
	verify(errIdentity, g.Token(user, app, func(tok *paseto.Token) { tok.SetIssuer(app) }))
	verify(errIdentity, g.Token(user, app, func(tok *paseto.Token) { tok.SetExpiration(g.Now().Add(61 * time.Second)) }))
	verify(errIdentity, g.Token(user, app, func(tok *paseto.Token) { tok.SetString("uri", "") }))
	g.Advance(time.Minute)
	verify(errIdentity, valid)
	for range 4 {
		g.Advance(4 * time.Minute)
		g.Rotate()
		if err := v.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	verify(nil, g.Token(user, app))
	g.Down.Store(true)
	g.Advance(4 * time.Minute)
	if err := v.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	verify(nil, g.Token(user, app))
	g.Advance(time.Minute)
	if v.Ready() {
		t.Fatal("expired keys ready")
	}
	verify(ErrUnavailable, g.Token(user, app))
	g.Down.Store(false)
	g.Advance(10 * time.Second)
	if err := v.Maintain(t.Context()); err != nil {
		t.Fatal(err)
	}
	verify(nil, g.Token(user, app))
	old := g.Token(user, app)
	g.Rotate()
	g.Advance(6 * time.Second)
	verify(nil, g.Token(user, app))
	verify(errIdentity, old)
}

// Captured by Access Gateway's TestIdentityWireFixture.
func TestGatewayWireFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/identity-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Now    time.Time
		KeySet json.RawMessage `json:"key_set"`
		Token  string
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(fixture.KeySet) }))
	defer srv.Close()
	v := &Verifier{now: func() time.Time { return fixture.Now }, endpoint: srv.URL, client: srv.Client()}
	r := httptest.NewRequest("PUT", "/v1/kv/global.theme", nil)
	r.Header.Set(Header, fixture.Token)
	got, err := v.Verify(r)
	if err != nil || got.App != "https://app.example" || got.User != "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa" {
		t.Fatalf("fixture %v %v", got, err)
	}
}
