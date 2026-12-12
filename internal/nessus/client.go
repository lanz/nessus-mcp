// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

// Package nessus is a small client for the Nessus REST API (https://<scanner>:8834).
//
// It covers only the endpoints this server uses. The scanner documents its API at
// https://<scanner>:8834/api. The client verifies TLS by default, sends API keys in the
// X-ApiKeys header, never follows redirects (which would carry the keys elsewhere),
// retries GETs on rate limits and transient errors, and bounds every request in time and
// response size.
package nessus

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTimeout = 60 * time.Second
	defaultRetries = 3
	maxBackoff     = 30 * time.Second
	maxJSONBytes   = 64 << 20
)

// Config configures a Client.
type Config struct {
	URL       string // https://scanner.example.com:8834
	AccessKey string
	SecretKey string
	// CABundle is a PEM file of CA certificates to trust in addition to the system pool.
	// Nessus scanners usually present self-signed certificates.
	CABundle string
	// Insecure skips certificate verification. Use only on trusted networks.
	Insecure  bool
	Timeout   time.Duration // per request; default 60s
	Retries   int           // retries for GET requests; default 3, negative for none
	UserAgent string
}

// Client calls one Nessus scanner.
type Client struct {
	base    *url.URL
	keys    string
	agent   string
	retries int
	http    *http.Client
	stream  *http.Client                               // for downloads: no overall timeout; the caller's context bounds it
	sleep   func(context.Context, time.Duration) error // replaced in tests
}

// String names the client by its scanner. It's what fmt prints for a client, with %v,
// %+v, %s, and %#v alike, so printing one never shows its API keys.
func (c *Client) String() string {
	if c == nil {
		return "nessus.Client(nil)"
	}
	return "nessus.Client(" + c.Host() + ")"
}

// GoString is String, for %#v.
func (c *Client) GoString() string { return c.String() }

// New validates cfg and returns a client. It makes no requests.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.URL), "/"))
	if err != nil || u.Host == "" {
		return nil, errors.New("the Nessus URL must look like https://scanner.example.com:8834")
	}
	if u.Scheme != "https" {
		return nil, errors.New("the Nessus URL must use https")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("the Nessus URL must be just the scheme, host and port")
	}
	if cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("both an access key and a secret key are required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case cfg.Insecure:
		tlsCfg.InsecureSkipVerify = true
	case cfg.CABundle != "":
		pem, err := os.ReadFile(cfg.CABundle)
		if err != nil {
			return nil, fmt.Errorf("reading the CA bundle: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the CA bundle contains no PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	retries := cfg.Retries
	switch {
	case retries == 0:
		retries = defaultRetries
	case retries < 0:
		retries = 0
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	transport.Proxy = nil // a scanner is local; don't send its keys through a proxy
	return &Client{
		base:    u,
		keys:    fmt.Sprintf("accessKey=%s; secretKey=%s", cfg.AccessKey, cfg.SecretKey),
		agent:   cfg.UserAgent,
		retries: retries,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("the scanner sent a redirect, which isn't followed")
			},
		},
		stream: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("the scanner sent a redirect, which isn't followed")
			},
		},
		sleep: sleepCtx,
	}, nil
}

// Host is the scanner's host and port, for messages.
func (c *Client) Host() string { return c.base.Host }

// Error is a non-2xx response from the scanner.
type Error struct {
	Method  string
	Path    string
	Status  int
	Message string // the scanner's "error" field, when it sent one
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	return fmt.Sprintf("Nessus %s /%s: %d %s", e.Method, e.Path, e.Status, msg)
}

// IsUnauthorized reports whether err means the API keys were rejected.
func IsUnauthorized(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusUnauthorized
}

// IsUnavailable reports whether err means the scanner's license or edition doesn't offer
// the endpoint ("API is not available" or "Route not available").
func IsUnavailable(err error) bool {
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusForbidden {
		return false
	}
	m := strings.ToLower(e.Message)
	return strings.Contains(m, "not available")
}

// Get calls GET path (relative to the scanner root) and decodes the JSON response into
// out, which may be nil.
func (c *Client) Get(ctx context.Context, path string, query url.Values, out any) error {
	return c.do(ctx, http.MethodGet, path, query, nil, true, out)
}

// GetAnonymous is Get without the API keys, for the scanner's public endpoints.
func (c *Client) GetAnonymous(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, nil, false, out)
}

// Post sends body as JSON to path and decodes the JSON response into out. POSTs are
// never retried, so a request the scanner acted on isn't repeated.
func (c *Client) Post(ctx context.Context, path string, query url.Values, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, query, data, true, out)
}

// Download streams the body of GET path into w, up to limit bytes, and returns how many
// bytes it wrote. It isn't retried: Nessus export downloads work only once.
func (c *Client) Download(ctx context.Context, path string, w io.Writer, limit int64) (int64, error) {
	path = strings.TrimLeft(path, "/")
	resp, err := c.sendWith(ctx, c.stream, http.MethodGet, c.url(path, nil), nil, true)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, c.read(resp, http.MethodGet, path, nil)
	}
	defer resp.Body.Close()
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return n, fmt.Errorf("downloading /%s: %w", path, err)
	}
	if n > limit {
		return n, fmt.Errorf("the download is larger than %d MB", limit>>20)
	}
	return n, nil
}

func (c *Client) url(path string, query url.Values) string {
	u := *c.base
	u.Path = c.base.Path + "/" + path
	u.RawQuery = query.Encode()
	return u.String()
}

type noRetriesKey struct{}

// WithoutRetries returns a context whose requests are tried once, for a check that's
// itself a retry, such as checking again for a scanner that didn't answer.
func WithoutRetries(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetriesKey{}, true)
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte, auth bool, out any) error {
	path = strings.TrimLeft(path, "/")
	target := c.url(path, query)
	var lastErr error
	for attempt := 0; ; attempt++ {
		resp, err := c.sendWith(ctx, c.http, method, target, body, auth)
		if err == nil {
			err = c.read(resp, method, path, out)
			if err == nil {
				return nil
			}
		}
		lastErr = err
		wait, retry := c.retryAfter(resp, err, attempt)
		if !retry || method != http.MethodGet || attempt >= c.retries || ctx.Err() != nil || ctx.Value(noRetriesKey{}) != nil {
			return lastErr
		}
		if err := c.sleep(ctx, wait); err != nil {
			return lastErr
		}
	}
}

func (c *Client) sendWith(ctx context.Context, hc *http.Client, method, rawURL string, body []byte, auth bool) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.agent != "" {
		req.Header.Set("User-Agent", c.agent)
	}
	if auth {
		req.Header.Set("X-ApiKeys", c.keys)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, connectionError(c.base.Host, err)
	}
	return resp, nil
}

func (c *Client) read(resp *http.Response, method, path string, out any) error {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBytes+1))
	if err != nil {
		return fmt.Errorf("reading the scanner's response: %w", err)
	}
	if len(body) > maxJSONBytes {
		return fmt.Errorf("the scanner's response to /%s is larger than %d MB", path, maxJSONBytes>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Method: method, Path: path, Status: resp.StatusCode}
		var payload struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &payload) == nil {
			e.Message = payload.Error
		}
		return e
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("the scanner's response to /%s isn't the expected JSON: %w", path, err)
	}
	return nil
}

// retryAfter decides whether to retry and how long to wait first.
func (c *Client) retryAfter(resp *http.Response, err error, attempt int) (time.Duration, bool) {
	backoff := min(time.Second<<attempt, maxBackoff)
	var e *Error
	if !errors.As(err, &e) {
		var ce *ConnectionError
		// Retry transient network failures, but not certificate or address problems.
		return backoff, errors.As(err, &ce) && ce.Transient
	}
	switch e.Status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return 0, false
	}
	if resp != nil {
		if secs, perr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); perr == nil && secs >= 0 {
			return min(time.Duration(secs)*time.Second, maxBackoff), true
		}
	}
	return backoff, true
}

// ConnectionError is a failure to reach the scanner at all.
type ConnectionError struct {
	Host      string
	Reason    string
	Transient bool
	Err       error
}

func (e *ConnectionError) Error() string {
	return fmt.Sprintf("can't reach Nessus at %s: %s", e.Host, e.Reason)
}
func (e *ConnectionError) Unwrap() error { return e.Err }

// IsTransient reports whether an error may pass with time alone: the network or DNS
// failing (as before a VPN connects), a timeout, or the scanner answering with a server
// error while it starts. A TLS certificate that isn't trusted or doesn't match, a
// redirect, rejected keys, and answers that aren't from Nessus don't pass that way.
func IsTransient(err error) bool {
	var ce *ConnectionError
	if errors.As(err, &ce) {
		// A host name that resolves only on a VPN fails as not found, not as temporary.
		var dnsErr *net.DNSError
		return ce.Transient || errors.As(ce.Err, &dnsErr)
	}
	var e *Error
	return errors.As(err, &e) && e.Status >= http.StatusInternalServerError
}

func connectionError(host string, err error) error {
	ce := &ConnectionError{Host: host, Err: err, Reason: "the connection failed", Transient: true}
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &unknownAuthority):
		ce.Reason = "its TLS certificate isn't trusted. Set NESSUS_CA_BUNDLE to the CA certificate that signed it (Nessus generates a self-signed CA)"
		ce.Transient = false
	case errors.As(err, &hostname):
		ce.Reason = "its TLS certificate doesn't match the host name in NESSUS_URL"
		ce.Transient = false
	case errors.As(err, &invalid):
		ce.Reason = "its TLS certificate is invalid or expired"
		ce.Transient = false
	case errors.As(err, &dnsErr):
		ce.Reason = "the host name doesn't resolve"
		ce.Transient = dnsErr.IsTemporary
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		ce.Reason = "the request timed out"
	case strings.Contains(err.Error(), "redirect"):
		ce.Reason = "it answered with a redirect, which isn't followed"
		ce.Transient = false
	}
	return ce
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
