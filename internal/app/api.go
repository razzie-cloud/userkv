// Package app implements the private, single-key UserKV API.
package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/razzie-cloud/userkv/internal/gatewayidentity"
	"github.com/razzie-cloud/userkv/internal/health"
	"github.com/razzie-cloud/userkv/internal/logging"
)

type server struct {
	db       *sql.DB
	verifier *gatewayidentity.Verifier
	monitor  *health.Monitor
}

func New(db *sql.DB, v *gatewayidentity.Verifier, m *health.Monitor) http.Handler {
	return &server{db, v, m}
}

var keyPattern = regexp.MustCompile(`^/v1/kv/([a-z][a-z0-9._-]{0,127})$`)
var strongTag = regexp.MustCompile(`^"[\x21\x23-\x7e\x80-\xff]*"$`)

const maxValue = 64 << 10

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/readyz" && !s.verifier.Ready() && (r.Method == "HEAD" || r.Method == "GET") {
		w.WriteHeader(503)
		return
	}
	if s.monitor.Handle(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	result := s.handle(r.WithContext(ctx))
	if result.tag != "" {
		w.Header().Set("ETag", result.tag)
	}
	if result.status == 405 {
		w.Header().Set("Allow", "GET, PUT, DELETE")
	}
	w.WriteHeader(result.status)
	if result.status >= 400 {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": codes[result.status]})
	} else if result.body != nil {
		_, _ = w.Write(result.body)
	}
}

type response struct {
	status int
	tag    string
	body   []byte
}

var codes = map[int]string{
	400: "invalid_request",
	401: "invalid_assertion",
	403: "read_denied",
	404: "not_found",
	405: "method_not_allowed",
	409: "quota_exceeded",
	412: "precondition_failed",
	413: "value_too_large",
	415: "unsupported_media_type",
	428: "precondition_required",
	503: "unavailable",
}

func status(n int) response { return response{status: n} }

func (s *server) handle(r *http.Request) response {
	path := keyPattern.FindStringSubmatch(r.URL.EscapedPath())
	if path == nil || r.URL.RawPath != "" {
		return status(400)
	}
	logging.SetRoute(r.Context(), "/v1/kv/{key}")
	id, err := s.verifier.Verify(r)
	if errors.Is(err, gatewayidentity.ErrUnavailable) {
		return status(503)
	}
	if err != nil {
		return status(401)
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery || (r.URL.RawQuery != "" && (r.Method != "GET" || len(q) != 1 || len(q["writer"]) != 1 || !gatewayidentity.ValidOrigin(q.Get("writer")))) {
		return status(400)
	}
	if r.Header.Values("X-Auth-Request-User") != nil || r.Header.Values("X-Auth-Request-Name") != nil ||
		(r.Method != "PUT" && r.Header.Values("UserKV-Readers") != nil) {
		return status(400)
	}
	switch r.Method {
	case "GET":
		writer := q.Get("writer")
		if writer == "" {
			writer = id.App
		}
		return s.get(r.Context(), id, writer, path[1])
	case "PUT", "DELETE":
		tag, problem := condition(r)
		if problem != 0 {
			return status(problem)
		}
		change := mutation{key: path[1], tag: tag, delete: r.Method == "DELETE"}
		if !change.delete {
			readers, ok := scope(r.Header.Values("UserKV-Readers"))
			if !ok {
				return status(400)
			}
			change.readers = readers
			typ, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || len(r.Header.Values("Content-Type")) != 1 || typ != "application/json" || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
				return status(415)
			}
			data, err := io.ReadAll(io.LimitReader(r.Body, maxValue+1))
			if len(data) > maxValue {
				return status(413)
			}
			if err != nil || !utf8.Valid(data) || !json.Valid(data) {
				return status(400)
			}
			change.value = data
		}
		return s.write(r.Context(), id, change)
	default:
		return status(405)
	}
}

func condition(r *http.Request) (string, int) {
	match, none := r.Header.Values("If-Match"), r.Header.Values("If-None-Match")
	switch {
	case len(match)+len(none) == 0:
		return "", 428
	case len(match)+len(none) != 1:
		return "", 400
	case len(none) == 1 && none[0] == "*" && r.Method == "PUT":
		return "", 0
	case len(match) == 1 && strongTag.MatchString(match[0]):
		return match[0], 0
	default:
		return "", 400
	}
}

// nil preserves existing readers. An empty, non-nil slice resets to private.
func scope(fields []string) ([]string, bool) {
	if len(fields) == 0 {
		return nil, true
	}
	if len(fields) != 1 || len(fields[0]) > 8192 {
		return nil, false
	}
	switch fields[0] {
	case "self":
		return []string{}, true
	case "*":
		return []string{"*"}, true
	}
	readers := strings.Split(fields[0], ",")
	seen := map[string]bool{}
	for i, raw := range readers {
		origin := strings.Trim(raw, " \t")
		if seen[origin] || !gatewayidentity.ValidOrigin(origin) {
			return nil, false
		}
		readers[i] = origin
		seen[origin] = true
	}
	return readers, true
}
