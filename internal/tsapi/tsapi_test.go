package tsapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type server struct {
	*httptest.Server
	tokenCalls atomic.Int32
	lastPath   string
	lastBody   string
	lastHeader http.Header
	handler    func(w http.ResponseWriter, r *http.Request)
}

func newServer(t *testing.T) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/oauth/token" {
			s.tokenCalls.Add(1)
			_ = r.ParseForm()
			if r.PostForm.Get("client_id") != "id" || r.PostForm.Get("client_secret") != "secret" || r.PostForm.Get("grant_type") != "client_credentials" {
				http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		s.lastPath, s.lastBody, s.lastHeader = r.URL.EscapedPath(), string(body), r.Header.Clone()
		s.handler(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) client(observe func(string, int)) *Client {
	return New(Config{BaseURL: s.URL + "/", Tailnet: "tailnet.example", ClientID: "id", ClientSecret: "secret", Observe: observe})
}

func TestGetSendsHuJSONAcceptAndReadsETag(t *testing.T) {
	s := newServer(t)
	s.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "abc123")
		_, _ = w.Write([]byte("// c\n{}"))
	}
	c := s.client(nil)
	doc, etag, err := c.Get(context.Background())
	if err != nil || string(doc) != "// c\n{}" || etag != "abc123" {
		t.Fatalf("got %q %q %v", doc, etag, err)
	}
	if s.lastPath != "/api/v2/tailnet/tailnet.example/acl" || s.lastHeader.Get("Accept") != "application/hujson" {
		t.Fatalf("path %q accept %q", s.lastPath, s.lastHeader.Get("Accept"))
	}
	if _, _, err := c.Get(context.Background()); err != nil || s.tokenCalls.Load() != 1 {
		t.Fatalf("token must be cached: calls=%d err=%v", s.tokenCalls.Load(), err)
	}
}

func TestSetHeadersAndOutcomes(t *testing.T) {
	s := newServer(t)
	cases := []struct {
		name    string
		status  int
		body    string
		wantErr func(error) bool
	}{
		{"ok", 200, `{}`, func(err error) bool { return err == nil }},
		{"412", 412, `{"message":"precondition failed, invalid old hash"}`, func(err error) bool { return errors.Is(err, ErrPreconditionFailed) }},
		{"400 tests", 400, `{"message":"test(s) failed","data":[{"user":"a@example.com","errors":["want: Drop, got: Accept"]}]}`, func(err error) bool {
			var ve *ValidationError
			return errors.As(err, &ve) && ve.Message == "test(s) failed; a@example.com: want: Drop, got: Accept"
		}},
		{"429", 429, `{"message":"too many requests"}`, func(err error) bool {
			var se *StatusError
			return errors.As(err, &se) && se.Code == 429 && se.RetryAfter == 7*time.Second
		}},
		{"500", 500, `boom`, func(err error) bool {
			var se *StatusError
			return errors.As(err, &se) && se.Code == 500 && se.Message == "boom"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s.handler = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("ETag", "new")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}
			etag, err := s.client(nil).Set(context.Background(), []byte("{}"), "old")
			if !tc.wantErr(err) {
				t.Fatalf("err = %v", err)
			}
			if err == nil && etag != "new" {
				t.Fatalf("etag = %q", etag)
			}
			if s.lastHeader.Get("If-Match") != "old" || s.lastHeader.Get("Content-Type") != "application/hujson" || s.lastBody != "{}" {
				t.Fatalf("request: %v body %q", s.lastHeader, s.lastBody)
			}
		})
	}
}

func TestValidateOutcomes(t *testing.T) {
	s := newServer(t)
	cases := []struct {
		name, body string
		status     int
		wantMsg    string
	}{
		{"clean", `{}`, 200, ""},
		{"warnings only", `{"message":"warning(s) found","data":[{"user":"g","warnings":["ignored"]}]}`, 200, ""},
		{"errors in 200", `{"message":"test(s) failed","data":[{"user":"u","errors":["bad"]}]}`, 200, "test(s) failed; u: bad"},
		{"400", `{"message":"invalid policy: line 3"}`, 400, "invalid policy: line 3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s.handler = func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}
			err := s.client(nil).Validate(context.Background(), []byte("{}"))
			if tc.wantMsg == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Message != tc.wantMsg {
				t.Fatalf("err = %v, want %q", err, tc.wantMsg)
			}
		})
	}
	if s.lastPath != "/api/v2/tailnet/tailnet.example/acl/validate" {
		t.Fatalf("path = %q", s.lastPath)
	}
}

func TestObserverAndBadCredentials(t *testing.T) {
	s := newServer(t)
	s.handler = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }
	var ops []string
	c := s.client(func(op string, code int) { ops = append(ops, op+":"+http.StatusText(code)) })
	if _, _, err := c.Get(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if len(ops) != 1 || ops[0] != "get:Not Found" {
		t.Fatalf("ops = %v", ops)
	}
	bad := New(Config{BaseURL: s.URL, Tailnet: "-", ClientID: "id", ClientSecret: "wrong"})
	if _, _, err := bad.Get(context.Background()); err == nil {
		t.Fatal("wrong credentials must fail")
	}
}

func TestFakeETagSemantics(t *testing.T) {
	f := NewFake(`{}`)
	_, etag, _ := f.Get(context.Background())
	f.Replace(`{"x":1}`)
	if _, err := f.Set(context.Background(), []byte("{}"), etag); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("err = %v", err)
	}
	if _, err := f.Set(context.Background(), []byte("{}"), f.ETag()); err != nil {
		t.Fatal(err)
	}
}
