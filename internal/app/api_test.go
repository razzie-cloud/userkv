package app

import (
	"database/sql"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/razzie-cloud/userkv/internal/db"
	"github.com/razzie-cloud/userkv/internal/gatewayidentity"
	"github.com/razzie-cloud/userkv/internal/testgateway"
)

func TestInput(t *testing.T) {
	for _, bad := range []string{"", "*,https://a", "https://a,", "https://a, https://a", "https://*.example.org", "https://a:0", "https://a/", "https://a#", "self,*", "https://user@a", "https://a?x", strings.Repeat("x", 8193)} {
		if _, ok := scope([]string{bad}); ok {
			t.Errorf("accepted %.40s", bad)
		}
	}
	if _, ok := scope([]string{"self", "*"}); ok {
		t.Error("duplicate readers")
	}
	for _, tc := range []struct {
		method      string
		match, none []string
		want        int
	}{
		{"PUT", nil, nil, 428}, {"PUT", []string{"*"}, nil, 400}, {"DELETE", nil, []string{"*"}, 400},
		{"PUT", []string{`W/"a"`}, nil, 400}, {"PUT", []string{`"a","b"`}, nil, 400},
		{"PUT", []string{`"a"`, `"b"`}, nil, 400}, {"PUT", []string{`"a"`}, []string{"*"}, 400},
		{"PUT", nil, []string{`"a"`}, 400}, {"PUT", nil, []string{"*", "*"}, 400},
	} {
		r := httptest.NewRequest(tc.method, "/", nil)
		r.Header["If-Match"] = tc.match
		r.Header["If-None-Match"] = tc.none
		if _, got := condition(r); got != tc.want {
			t.Errorf("%+v got %d", tc, got)
		}
	}
}

func database(t *testing.T) *sql.DB {
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("set disposable loopback TEST_DATABASE_URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" && u.Hostname() != "localhost" || u.Query().Has("host") {
		t.Fatal("expected disposable loopback database")
	}
	conn, err := sql.Open("pgx", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = db.Migrate(t.Context(), conn); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestPreferences(t *testing.T) {
	g := testgateway.New(t)
	v, err := gatewayidentity.New(t.Context(), g.URL)
	if err != nil {
		t.Fatal(err)
	}
	api := New(database(t), v, nil)
	user := uuid.NewString()
	const home = "https://home.example.org"
	a, b, c, d := g.Token(user, home), g.Token(user, "https://b"), g.Token(user, "https://b:443"), g.Token(uuid.NewString(), home)
	const path = "/v1/kv/global.theme"
	shared := path + "?writer=" + url.QueryEscape(home)
	call := func(want int, token, method, target, tag, scope, value string) string {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(value))
		r.Header.Set(gatewayidentity.Header, token)
		r.Header.Set("Content-Type", "application/json")
		if tag == "*" {
			r.Header.Set("If-None-Match", "*")
		} else if tag != "" {
			r.Header.Set("If-Match", tag)
		}
		if scope != "" {
			r.Header.Set("UserKV-Readers", scope)
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		got := w.Header().Get("ETag")
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || want >= 400 && got != "" || want == 200 && w.Body.String() != value {
			t.Fatalf("%s %s got %d %.100s want %d", method, target, w.Code, w.Body.String(), want)
		}
		return got
	}
	call(401, "", "GET", path, "", "", "")
	call(400, a, "GET", "/v1/kv/%61", "", "", "")
	call(400, a, "PUT", path, "*", "*", "null true")
	call(400, a, "PUT", path, "*", "*", "\"\xff\"")
	call(413, a, "PUT", path, "*", "*", strings.Repeat(" ", maxValue)+"1")
	tag := call(201, a, "PUT", path, "*", "", "null")
	call(412, a, "PUT", path, "*", "*", "true")
	call(403, b, "GET", shared, "", "", "")
	call(200, a, "GET", path, "", "", "null")
	tag = call(204, a, "PUT", path, tag, "https://b, https://c", "null")
	call(403, c, "GET", shared, "", "", "")
	call(400, b, "DELETE", shared, tag, "", "")
	call(412, b, "DELETE", path, tag, "", "")
	call(201, b, "PUT", path, "*", "", "false")
	for _, body := range []string{` "a\u0041" `, " [1e-009,123456789012345678901234567890] \n", "true", "{}", "123.00", "null"} {
		tag = call(204, a, "PUT", path, tag, "", body)
		if call(200, b, "GET", shared, "", "", body) != tag {
			t.Fatal("tag mismatch")
		}
	}
	prev := tag
	tag = call(204, a, "PUT", path, tag, "*", "null")
	call(200, c, "GET", shared, "", "", "null")
	call(404, d, "GET", path, "", "", "")
	call(412, a, "PUT", path, prev, "self", "true")
	tag = call(204, a, "PUT", path, tag, "self", "null")
	call(403, b, "GET", shared, "", "", "")
	call(204, a, "DELETE", path, tag, "", "")
	call(201, a, "PUT", path, "*", "", "1")
	call(412, a, "DELETE", path, tag, "", "")
	call(200, b, "GET", path, "", "", "false")
}

func TestReplicaQuotas(t *testing.T) {
	replicas := []*server{{db: database(t)}, {db: database(t)}}
	for _, n := range []int{255, 15} {
		user := uuid.NewString()
		size := 1
		if n == 15 {
			size = maxValue
		}
		_, err := replicas[0].db.Exec(`INSERT INTO preferences(owner_id,writer_origin,key,value,version)
 SELECT $1,'https://a','k'||i,('1'||repeat(' ',$2-1))::json,gen_random_uuid() FROM generate_series(1,$3::int) i`, user, size, n)
		if err != nil {
			t.Fatal(err)
		}
		results := make(chan int, 2)
		for i, s := range replicas {
			go func() {
				id := gatewayidentity.Identity{User: user, App: fmt.Sprintf("https://a%d", i)}
				results <- s.write(t.Context(), id, mutation{key: "new", value: []byte("1" + strings.Repeat(" ", size-1))}).status
			}()
		}
		x, y := <-results, <-results
		if !(x == 201 && y == 409 || x == 409 && y == 201) {
			t.Fatalf("quota %d got %d %d", n, x, y)
		}
	}
}

func TestCompetingMutations(t *testing.T) {
	replicas := []*server{{db: database(t)}, {db: database(t)}}
	id := gatewayidentity.Identity{User: uuid.NewString(), App: "https://writer"}
	race := func(a, b mutation, want int) response {
		t.Helper()
		ch := make(chan response, 2)
		start := make(chan struct{})
		for i, m := range []mutation{a, b} {
			go func() { <-start; ch <- replicas[i].write(t.Context(), id, m) }()
		}
		close(start)
		x, y := <-ch, <-ch
		if x.status == 412 {
			x, y = y, x
		}
		if x.status != want || y.status != 412 {
			t.Fatalf("got %d %d want %d and 412", x.status, y.status, want)
		}
		return x
	}
	m := mutation{key: "same", value: []byte("null"), readers: []string{"*"}}
	m.tag = race(m, m, 201).tag
	m.readers = []string{}
	m.tag = race(m, m, 204).tag
	reader := gatewayidentity.Identity{User: id.User, App: "https://reader"}
	for _, s := range replicas {
		if got := s.get(t.Context(), reader, id.App, m.key); got.status != 403 {
			t.Fatalf("scope change returned %d", got.status)
		}
	}
	m.delete = true
	race(m, m, 204)
}
