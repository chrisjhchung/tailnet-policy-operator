// Package tsapi is a thin client for the Tailscale policy file API.
package tsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// PolicyAPI is the slice of the Tailscale API the operator needs.
type PolicyAPI interface {
	// Get returns the live policy as HuJSON together with its ETag.
	Get(ctx context.Context) (doc []byte, etag string, err error)
	// Validate checks a candidate policy (including its embedded tests) without saving it.
	// A rejected policy yields a *ValidationError.
	Validate(ctx context.Context, doc []byte) error
	// Set replaces the policy, guarded by If-Match. A stale ETag yields ErrPreconditionFailed;
	// a rejected policy yields a *ValidationError. It returns the new ETag.
	Set(ctx context.Context, doc []byte, ifMatch string) (etag string, err error)
}

// ErrPreconditionFailed means the If-Match ETag no longer matches the live policy.
var ErrPreconditionFailed = errors.New("policy changed since it was read (412)")

// ValidationError carries Tailscale's rejection message verbatim.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

// StatusError is any other non-2xx answer.
type StatusError struct {
	Code       int
	Message    string
	RetryAfter time.Duration
}

func (e *StatusError) Error() string { return fmt.Sprintf("tailscale API: %d %s", e.Code, e.Message) }

// Config configures a Client.
type Config struct {
	// BaseURL is the API root, e.g. https://api.tailscale.com.
	BaseURL      string
	Tailnet      string
	ClientID     string
	ClientSecret string
	// Observe, when set, is called after every request with the operation and HTTP status (0 on transport error).
	Observe func(op string, code int)
}

// Client implements PolicyAPI over net/http with OAuth client credentials.
type Client struct {
	base    string
	tailnet string
	http    *http.Client
	observe func(op string, code int)
}

// New builds a Client. The OAuth token is cached and refreshed by oauth2.
func New(cfg Config) *Client {
	base := strings.TrimRight(cfg.BaseURL, "/")
	oc := clientcredentials.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		TokenURL:     base + "/api/v2/oauth/token",
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	plain := &http.Client{Timeout: 30 * time.Second}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, plain)
	return &Client{
		base:    base,
		tailnet: cfg.Tailnet,
		http:    &http.Client{Timeout: 30 * time.Second, Transport: &oauth2.Transport{Source: oc.TokenSource(ctx), Base: http.DefaultTransport}},
		observe: cfg.Observe,
	}
}

func (c *Client) url(suffix string) string {
	return c.base + "/api/v2/tailnet/" + url.PathEscape(c.tailnet) + suffix
}

// do sends a request and returns the status, headers and body.
func (c *Client) do(ctx context.Context, op, method, target string, body []byte, header map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.report(op, 0)
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	c.report(op, resp.StatusCode)
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp, data, err
}

func (c *Client) report(op string, code int) {
	if c.observe != nil {
		c.observe(op, code)
	}
}

// Get implements PolicyAPI.
func (c *Client) Get(ctx context.Context) ([]byte, string, error) {
	resp, body, err := c.do(ctx, "get", http.MethodGet, c.url("/acl"), nil, map[string]string{"Accept": "application/hujson"})
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", statusError(resp, body)
	}
	return body, resp.Header.Get("ETag"), nil
}

// Validate implements PolicyAPI.
func (c *Client) Validate(ctx context.Context, doc []byte) error {
	resp, body, err := c.do(ctx, "validate", http.MethodPost, c.url("/acl/validate"), doc, map[string]string{"Content-Type": "application/hujson"})
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if msg := validationFailure(body); msg != "" {
			return &ValidationError{Message: msg}
		}
		return nil
	case http.StatusBadRequest:
		return &ValidationError{Message: failureMessage(body)}
	}
	return statusError(resp, body)
}

// Set implements PolicyAPI.
func (c *Client) Set(ctx context.Context, doc []byte, ifMatch string) (string, error) {
	resp, body, err := c.do(ctx, "set", http.MethodPost, c.url("/acl"), doc, map[string]string{
		"Content-Type": "application/hujson",
		"If-Match":     ifMatch,
	})
	if err != nil {
		return "", err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Header.Get("ETag"), nil
	case http.StatusPreconditionFailed:
		return "", ErrPreconditionFailed
	case http.StatusBadRequest:
		return "", &ValidationError{Message: failureMessage(body)}
	}
	return "", statusError(resp, body)
}

type failureBody struct {
	Message string `json:"message"`
	Data    []struct {
		User     string   `json:"user"`
		Errors   []string `json:"errors"`
		Warnings []string `json:"warnings"`
	} `json:"data"`
}

// validationFailure returns the failure text of a 200 validate answer, or "" when it passed.
// Warnings alone do not fail validation.
func validationFailure(body []byte) string {
	var fb failureBody
	if json.Unmarshal(body, &fb) != nil {
		return ""
	}
	for _, d := range fb.Data {
		if len(d.Errors) > 0 {
			return failureMessage(body)
		}
	}
	return ""
}

// failureMessage renders Tailscale's {message, data[].errors} body verbatim, falling back to the raw body.
func failureMessage(body []byte) string {
	var fb failureBody
	if json.Unmarshal(body, &fb) != nil || fb.Message == "" {
		return strings.TrimSpace(string(body))
	}
	parts := []string{fb.Message}
	for _, d := range fb.Data {
		for _, e := range d.Errors {
			if d.User != "" {
				e = d.User + ": " + e
			}
			parts = append(parts, e)
		}
	}
	return strings.Join(parts, "; ")
}

func statusError(resp *http.Response, body []byte) error {
	se := &StatusError{Code: resp.StatusCode, Message: failureMessage(body)}
	if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
		se.RetryAfter = time.Duration(secs) * time.Second
	}
	return se
}
