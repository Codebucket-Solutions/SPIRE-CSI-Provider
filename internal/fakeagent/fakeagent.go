// Package fakeagent is a test double for the SPIRE agent's Delegated Identity
// API. It follows the agent's behaviour: an empty first update for unknown
// pods, cached tokens that renew at half their life, and certificates that are
// issued again when DNS names change. It is never used outside tests.
package fakeagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"time"

	delegated "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const TrustDomain = "example.test"

type entry struct {
	domain  string
	id      string
	dns     []string
	cert    *delegated.X509SVIDWithKey
	renewAt time.Time
	tokens  map[string]*types.JWTSVID
}

type Agent struct {
	delegated.UnimplementedDelegatedIdentityServer
	TokenLife, CertLife time.Duration
	ErrorRate           float64 // share of calls that fail
	Bundle              []byte

	// Hooks let tests return wrong answers.
	ChangeCert  func(*delegated.SubscribeToX509SVIDsResponse)
	ChangeToken func(*delegated.FetchJWTSVIDsResponse)

	mu      sync.Mutex
	changed chan struct{}
	entries map[string]*entry
	caKey   *ecdsa.PrivateKey
	ca      *x509.Certificate
	Asked   []string // selectors received
}

func New() *Agent {
	a := &Agent{
		TokenLife: 5 * time.Minute,
		CertLife:  time.Hour,
		entries:   map[string]*entry{},
		changed:   make(chan struct{}),
	}
	a.caKey, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	t := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(48 * time.Hour),
	}
	a.Bundle, _ = x509.CreateCertificate(rand.Reader, t, t, a.caKey.Public(), a.caKey)
	a.ca, _ = x509.ParseCertificate(a.Bundle)
	return a
}

func (a *Agent) notify() {
	close(a.changed)
	a.changed = make(chan struct{})
}

// Register adds or updates a pod, as the SPIRE controller does.
func (a *Agent) Register(uid, namespace string, dns ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entries[uid]
	if e == nil {
		e = &entry{tokens: map[string]*types.JWTSVID{}}
		a.entries[uid] = e
	}
	e.domain = TrustDomain
	e.id = "/app/" + namespace
	e.dns = append([]string{namespace}, dns...)
	e.cert = nil
	a.notify()
}

// SetID gives a registered pod another ID, as a changed registration does.
func (a *Agent) SetID(uid, domain, path string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.entries[uid]
	e.domain, e.id = domain, path
	e.cert = nil
	clear(e.tokens)
	a.notify()
}

func (a *Agent) Remove(uid string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.entries, uid)
	a.notify()
}

func (a *Agent) find(sel []*types.Selector) *entry {
	if len(sel) != 1 || sel[0].Type != "k8s" {
		return nil
	}
	a.Asked = append(a.Asked, sel[0].Value)
	if len(a.Asked) > 1000 {
		a.Asked = a.Asked[500:]
	}
	return a.entries[strings.TrimPrefix(sel[0].Value, "pod-uid:")]
}

func (a *Agent) fail() error {
	if mrand.Float64() < a.ErrorRate {
		return status.Error(codes.Unavailable, "injected failure")
	}
	return nil
}

func (a *Agent) issue(e *entry) *delegated.X509SVIDWithKey {
	if e.cert != nil && time.Now().Before(e.renewAt) {
		return e.cert
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	end := time.Now().Add(a.CertLife)
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: e.dns[0]},
		DNSNames:     e.dns,
		URIs:         []*url.URL{{Scheme: "spiffe", Host: e.domain, Path: e.id}},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		NotBefore:    time.Now().Add(-10 * time.Second),
		NotAfter:     end,
	}
	raw, _ := x509.CreateCertificate(rand.Reader, t, a.ca, key.Public(), a.caKey)
	pk, _ := x509.MarshalPKCS8PrivateKey(key)

	e.cert = &delegated.X509SVIDWithKey{
		X509SvidKey: pk,
		X509Svid: &types.X509SVID{
			Id:        &types.SPIFFEID{TrustDomain: e.domain, Path: e.id},
			CertChain: [][]byte{raw},
			ExpiresAt: end.Unix(),
		},
	}
	e.renewAt = time.Now().Add(a.CertLife / 2)
	return e.cert
}

func (a *Agent) SubscribeToX509SVIDs(
	r *delegated.SubscribeToX509SVIDsRequest,
	s delegated.DelegatedIdentity_SubscribeToX509SVIDsServer,
) error {
	if err := a.fail(); err != nil {
		return err
	}
	for {
		a.mu.Lock()
		resp := &delegated.SubscribeToX509SVIDsResponse{}
		if e := a.find(r.Selectors); e != nil {
			resp.X509Svids = []*delegated.X509SVIDWithKey{a.issue(e)}
		}
		if a.ChangeCert != nil && len(resp.X509Svids) > 0 {
			a.ChangeCert(resp)
		}
		changed := a.changed
		a.mu.Unlock()

		if err := s.Send(resp); err != nil {
			return err
		}
		select {
		case <-changed:
		case <-s.Context().Done():
			return nil
		}
	}
}

func (a *Agent) SubscribeToX509Bundles(
	_ *delegated.SubscribeToX509BundlesRequest,
	s delegated.DelegatedIdentity_SubscribeToX509BundlesServer,
) error {
	if err := a.fail(); err != nil {
		return err
	}
	resp := &delegated.SubscribeToX509BundlesResponse{
		CaCertificates: map[string][]byte{"spiffe://" + TrustDomain: a.Bundle},
	}
	if err := s.Send(resp); err != nil {
		return err
	}
	<-s.Context().Done()
	return nil
}

// Token builds an unsigned test token.
func Token(id string, aud any, exp time.Time) string {
	b, _ := json.Marshal(map[string]any{
		"sub": id,
		"aud": aud,
		"exp": exp.Unix(),
		"n":   mrand.Uint64(),
	})
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".test"
}

func (a *Agent) FetchJWTSVIDs(
	_ context.Context,
	r *delegated.FetchJWTSVIDsRequest,
) (*delegated.FetchJWTSVIDsResponse, error) {
	if err := a.fail(); err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.find(r.Selectors)
	if e == nil {
		return nil, status.Error(codes.PermissionDenied, "no identity issued")
	}

	aud := fmt.Sprint(r.Audience)
	// The agent renews when half the life, plus or minus 10%, is left.
	limit := time.Duration(float64(a.TokenLife) * (0.45 + mrand.Float64()*0.1))
	if t := e.tokens[aud]; t == nil || time.Until(time.Unix(t.ExpiresAt, 0)) <= limit {
		exp := time.Now().Add(a.TokenLife)
		e.tokens[aud] = &types.JWTSVID{
			Id:        &types.SPIFFEID{TrustDomain: e.domain, Path: e.id},
			ExpiresAt: exp.Unix(),
			Token:     Token("spiffe://"+e.domain+e.id, r.Audience, exp),
		}
	}

	resp := &delegated.FetchJWTSVIDsResponse{Svids: []*types.JWTSVID{e.tokens[aud]}}
	if a.ChangeToken != nil {
		a.ChangeToken(resp)
	}
	return resp, nil
}
