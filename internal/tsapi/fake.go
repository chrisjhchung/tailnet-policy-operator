package tsapi

import (
	"context"
	"fmt"
	"slices"
	"sync"
)

// Fake is an in-memory PolicyAPI for tests. It mimics ETag semantics.
type Fake struct {
	mu   sync.Mutex
	doc  []byte
	etag int

	// ValidateErr, GetErr and SetErr are returned by the matching call when non-nil.
	ValidateErr error
	GetErr      error
	SetErr      error
	// BeforeSet runs under no lock just before Set checks the ETag; tests use it to race an edit in.
	BeforeSet func()

	gets, validates, sets int
	lastSet               []byte
}

// NewFake returns a Fake holding doc.
func NewFake(doc string) *Fake { return &Fake{doc: []byte(doc), etag: 1} }

// Replace simulates an out-of-band edit: new content, new ETag.
func (f *Fake) Replace(doc string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doc, f.etag = []byte(doc), f.etag+1
}

// Doc returns the current live document.
func (f *Fake) Doc() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.doc)
}

// ETag returns the current ETag.
func (f *Fake) ETag() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.etagString()
}

func (f *Fake) etagString() string { return fmt.Sprintf("etag-%d", f.etag) }

// Calls returns how many Get, Validate and Set calls were made.
func (f *Fake) Calls() (gets, validates, sets int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets, f.validates, f.sets
}

// LastSet returns the body of the most recent successful Set.
func (f *Fake) LastSet() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.lastSet)
}

// Get implements PolicyAPI.
func (f *Fake) Get(context.Context) ([]byte, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if f.GetErr != nil {
		return nil, "", f.GetErr
	}
	return slices.Clone(f.doc), f.etagString(), nil
}

// Validate implements PolicyAPI.
func (f *Fake) Validate(context.Context, []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validates++
	return f.ValidateErr
}

// Set implements PolicyAPI.
func (f *Fake) Set(_ context.Context, doc []byte, ifMatch string) (string, error) {
	if f.BeforeSet != nil {
		f.BeforeSet()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets++
	if f.SetErr != nil {
		return "", f.SetErr
	}
	if ifMatch != f.etagString() {
		return "", ErrPreconditionFailed
	}
	f.doc, f.lastSet = slices.Clone(doc), slices.Clone(doc)
	f.etag++
	return f.etagString(), nil
}
