// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package nessus

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testAccess = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testSecret = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// scanner is a fake Nessus that serves fixture files by path.
func scanner(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := routes[r.Method+" "+r.URL.Path]; ok {
			h(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"The requested file was not found."}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fixture(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}
}

// authed serves h only when the request carries the test keys, like a real scanner.
func authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-ApiKeys") != "accessKey="+testAccess+"; secretKey="+testSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Invalid Credentials"}`))
			return
		}
		h(w, r)
	}
}

func newClient(t *testing.T, srv *httptest.Server, mod func(*Config)) *Client {
	t.Helper()
	cfg := Config{URL: srv.URL, AccessKey: testAccess, SecretKey: testSecret, Insecure: true, UserAgent: "test-agent"}
	if mod != nil {
		mod(&cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

func TestNewValidatesConfig(t *testing.T) {
	for name, cfg := range map[string]Config{
		"http":       {URL: "http://scanner:8834", AccessKey: "a", SecretKey: "b"},
		"no host":    {URL: "https://", AccessKey: "a", SecretKey: "b"},
		"userinfo":   {URL: "https://u:p@scanner:8834", AccessKey: "a", SecretKey: "b"},
		"query":      {URL: "https://scanner:8834/?x=1", AccessKey: "a", SecretKey: "b"},
		"no keys":    {URL: "https://scanner:8834"},
		"bad bundle": {URL: "https://scanner:8834", AccessKey: "a", SecretKey: "b", CABundle: filepath.Join(t.TempDir(), "missing.pem")},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := New(Config{URL: "https://scanner.example.com:8834/", AccessKey: "a", SecretKey: "b"}); err != nil {
		t.Errorf("trailing slash: %v", err)
	}
}

func TestHeadersAndDecoding(t *testing.T) {
	var got http.Header
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /server/status": func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Clone()
			fixture("status_ready.json")(w, r)
		},
	})
	st, err := newClient(t, srv, nil).Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "ready" {
		t.Errorf("status = %+v", st)
	}
	if got.Get("X-ApiKeys") != "accessKey="+testAccess+"; secretKey="+testSecret || got.Get("User-Agent") != "test-agent" || got.Get("Accept") != "application/json" {
		t.Errorf("headers = %v", got)
	}
}

func TestAnonymousSendsNoKeys(t *testing.T) {
	var keys string
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /server/properties": func(w http.ResponseWriter, r *http.Request) {
			keys = r.Header.Get("X-ApiKeys")
			fixture("properties_unauthenticated.json")(w, r)
		},
	})
	var p Properties
	if err := newClient(t, srv, nil).GetAnonymous(context.Background(), "server/properties", &p); err != nil {
		t.Fatal(err)
	}
	if keys != "" || p.License != nil || p.NessusType != "Nessus Professional" {
		t.Errorf("keys %q, properties %+v", keys, p)
	}
}

func TestTLSVerification(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{"GET /server/status": fixture("status_ready.json")})

	strict := newClient(t, srv, func(c *Config) { c.Insecure = false })
	_, err := strict.Status(context.Background())
	var ce *ConnectionError
	if !errors.As(err, &ce) || ce.Transient || !strings.Contains(err.Error(), "NESSUS_CA_BUNDLE") {
		t.Fatalf("untrusted certificate: %v", err)
	}

	bundle := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(bundle, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	trusted := newClient(t, srv, func(c *Config) { c.Insecure = false; c.CABundle = bundle })
	if _, err := trusted.Status(context.Background()); err != nil {
		t.Errorf("with the CA bundle: %v", err)
	}

	empty := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(empty, []byte("not a certificate"), 0o600)
	if _, err := New(Config{URL: srv.URL, AccessKey: "a", SecretKey: "b", CABundle: empty}); err == nil {
		t.Error("a bundle with no certificates should be rejected")
	}
}

func TestRetries(t *testing.T) {
	var calls atomic.Int32
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /server/status": func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) < 3 {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			fixture("status_ready.json")(w, r)
		},
	})
	c := newClient(t, srv, nil)
	var waits []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	if _, err := c.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 || len(waits) != 2 || waits[0] != 7*time.Second {
		t.Errorf("calls %d, waits %v", calls.Load(), waits)
	}
}

func TestRetriesGiveUp(t *testing.T) {
	var calls atomic.Int32
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /server/status": func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(http.StatusTooManyRequests) },
	})
	_, err := newClient(t, srv, func(c *Config) { c.Retries = 2 }).Status(context.Background())
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusTooManyRequests || calls.Load() != 3 {
		t.Errorf("err %v after %d calls", err, calls.Load())
	}
}

func TestWithoutRetries(t *testing.T) {
	var calls atomic.Int32
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /server/status": func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(http.StatusTooManyRequests) },
	})
	_, err := newClient(t, srv, func(c *Config) { c.Retries = 2 }).Status(WithoutRetries(context.Background()))
	if err == nil || calls.Load() != 1 {
		t.Errorf("err %v after %d calls", err, calls.Load())
	}
}

func TestNoRetryOnClientErrors(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
		var calls atomic.Int32
		srv := scanner(t, map[string]http.HandlerFunc{
			"GET /scans": func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":"API is not available"}`))
			},
		})
		err := newClient(t, srv, nil).Get(context.Background(), "scans", nil, nil)
		if calls.Load() != 1 {
			t.Errorf("%d: %d calls", status, calls.Load())
		}
		if status == http.StatusForbidden && !IsUnavailable(err) {
			t.Errorf("403 'API is not available' should be IsUnavailable: %v", err)
		}
		if status == http.StatusUnauthorized && !IsUnauthorized(err) {
			t.Errorf("401 should be IsUnauthorized: %v", err)
		}
	}
}

func TestErrorsNeverContainKeys(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /scans": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`not json`))
		},
	})
	err := newClient(t, srv, nil).Get(context.Background(), "scans", nil, nil)
	if err == nil || strings.Contains(err.Error(), testAccess) || strings.Contains(err.Error(), testSecret) {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "400 Bad Request") {
		t.Errorf("err = %v, want the status text when there's no error field", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	other := scanner(t, map[string]http.HandlerFunc{
		"GET /steal": func(w http.ResponseWriter, r *http.Request) { leaked.Store(r.Header.Get("X-ApiKeys") != "") },
	})
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /scans": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
		},
	})
	err := newClient(t, srv, nil).Get(context.Background(), "scans", nil, nil)
	if err == nil || leaked.Load() {
		t.Errorf("redirect followed (err %v, keys sent elsewhere: %v)", err, leaked.Load())
	}
}

func TestResponseSizeLimit(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /big": func(w http.ResponseWriter, r *http.Request) {
			chunk := []byte(strings.Repeat(" ", 1<<20))
			for range maxJSONBytes>>20 + 1 {
				_, _ = w.Write(chunk)
			}
		},
	})
	err := newClient(t, srv, nil).Get(context.Background(), "big", nil, &struct{}{})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("err = %v", err)
	}
}

func TestContextCancelStopsRetries(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /server/status": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
	})
	c := newClient(t, srv, nil)
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(ctx context.Context, d time.Duration) error { cancel(); return ctx.Err() }
	if _, err := c.Status(ctx); err == nil {
		t.Error("expected an error")
	}
}

func detectWith(t *testing.T, properties string) (*Capabilities, error) {
	t.Helper()
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /session": authed(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"username":"scan-reader","permissions":32,"type":"local"}`))
		}),
		"GET /server/properties": func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-ApiKeys") == "" {
				fixture("properties_unauthenticated.json")(w, r)
				return
			}
			fixture(properties)(w, r)
		},
		"GET /server/status": authed(fixture("status_ready.json")),
	})
	return Detect(context.Background(), newClient(t, srv, nil))
}

func TestDetectEditions(t *testing.T) {
	cases := []struct {
		fixture, edition string
		manager, agents  bool
	}{
		{"properties_manager.json", "manager", true, true},
		{"properties_professional.json", "professional", false, false},
		{"properties_expert.json", "expert", false, false},
	}
	for _, c := range cases {
		caps, err := detectWith(t, c.fixture)
		if err != nil {
			t.Fatalf("%s: %v", c.fixture, err)
		}
		if caps.Edition != c.edition || caps.IsManager() != c.manager || caps.Agents != c.agents {
			t.Errorf("%s: %+v", c.fixture, caps)
		}
		// These fixtures come from test scanners whose licenses include the scan API.
		if !caps.ScanAPI || !caps.Ready || caps.Version == "" || caps.User != "scan-reader" || caps.Role != "standard" {
			t.Errorf("%s: %+v", c.fixture, caps)
		}
	}
}

func TestDetectRestrictedLicense(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "properties_professional.json"))
	if err != nil {
		t.Fatal(err)
	}
	// A customer Professional license: same shape, scan API off.
	restricted := strings.ReplaceAll(string(data), `"scan_api": true`, `"scan_api": false`)
	if restricted == string(data) {
		t.Fatal("fixture has no scan_api flag to flip")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "p.json"), []byte(restricted), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /session": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"username":"u","permissions":64}`))
		},
		"GET /server/properties": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(restricted))
		},
	})
	caps, err := Detect(context.Background(), newClient(t, srv, nil))
	if err != nil {
		t.Fatal(err)
	}
	if caps.ScanAPI || caps.Edition != "professional" || caps.Ready || caps.Role != "administrator" {
		t.Errorf("caps = %+v", caps)
	}
}

func TestDetectRejectedKeys(t *testing.T) {
	srv := scanner(t, map[string]http.HandlerFunc{
		"GET /session":           authed(func(w http.ResponseWriter, r *http.Request) {}),
		"GET /server/properties": fixture("properties_unauthenticated.json"),
	})
	c := newClient(t, srv, func(c *Config) { c.SecretKey = "wrong" })
	if _, err := Detect(context.Background(), c); !errors.Is(err, ErrKeysRejected) {
		t.Errorf("err = %v, want ErrKeysRejected", err)
	}
}

func TestPropertiesNeverDecodesLicenseSecrets(t *testing.T) {
	// A real scanner returns the activation code, update password and other secrets in the
	// license object. The decoded types have no field for them, so they're dropped on read.
	secrets := []string{"activation_code", "update_password", "pendo_api_key", "drm", "customer_id", "server_uuid"}
	for _, typ := range []reflect.Type{reflect.TypeFor[Properties](), reflect.TypeFor[License]()} {
		for i := range typ.NumField() {
			tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
			if slices.Contains(secrets, tag) {
				t.Errorf("%s decodes %s", typ.Name(), tag)
			}
		}
	}
	srv := scanner(t, map[string]http.HandlerFunc{"GET /server/properties": fixture("properties_manager.json")})
	p, err := newClient(t, srv, nil).Properties(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p.License == nil || p.License.Type != "manager" || !p.Features["scan_api"] {
		t.Fatalf("properties = %+v", p)
	}
}

func TestRole(t *testing.T) {
	for perm, want := range map[int]string{0: "read-only", 16: "basic", 32: "standard", 64: "administrator", 128: "system administrator"} {
		if got := Role(perm); got != want {
			t.Errorf("Role(%d) = %q, want %q", perm, got, want)
		}
	}
}

func TestIsTransient(t *testing.T) {
	notFound := &net.DNSError{Err: "no such host", Name: "nessus.lab", IsNotFound: true}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"connection refused":         {connectionError("h", errors.New("connect: connection refused")), true},
		"timeout":                    {connectionError("h", context.DeadlineExceeded), true},
		"a name only a VPN resolves": {connectionError("h", notFound), true},
		"untrusted certificate":      {connectionError("h", x509.UnknownAuthorityError{}), false},
		"wrong host name":            {connectionError("h", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "h"}), false},
		"a redirect":                 {connectionError("h", errors.New("stopped after a redirect")), false},
		"starting up":                {&Error{Status: http.StatusServiceUnavailable}, true},
		"not Nessus":                 {&Error{Status: http.StatusNotFound}, false},
		"rejected keys":              {ErrKeysRejected, false},
		"no license details":         {errors.New("the scanner returned no license details"), false},
		"wrapped":                    {fmt.Errorf("detect: %w", connectionError("h", notFound)), true},
	} {
		if got := IsTransient(c.err); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// Printing a client, however it's formatted, never shows its keys.
func TestClientPrintsNoKeys(t *testing.T) {
	c, err := New(Config{URL: "https://scanner.example.com:8834", AccessKey: "access-secret-1", SecretKey: "secret-secret-2"})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%s", "%#v"} {
		out := fmt.Sprintf(format, c) + fmt.Sprintf(format, struct{ C *Client }{c})
		if strings.Contains(out, "secret-") || !strings.Contains(out, "scanner.example.com") {
			t.Errorf("%s: %s", format, out)
		}
	}
}
