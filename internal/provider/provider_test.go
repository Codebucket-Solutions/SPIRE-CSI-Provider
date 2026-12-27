package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	delegated "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"

	"github.com/Codebucket-Solutions/SPIRE-CSI-Provider/internal/fakeagent"
)

const (
	uidA = "aaaaaaaa-0000-4000-8000-000000000001"
	uidB = "bbbbbbbb-0000-4000-8000-000000000002"
)

func serve(t *testing.T, a *fakeagent.Agent, sock string) *grpc.Server {
	t.Helper()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	delegated.RegisterDelegatedIdentityServer(s, a)
	go s.Serve(l)
	t.Cleanup(s.Stop)
	return s
}

func setup(t *testing.T, timeout time.Duration, log io.Writer) (*Provider, *fakeagent.Agent, string, *grpc.Server) {
	t.Helper()
	a := fakeagent.New()
	sock := filepath.Join(t.TempDir(), "a.sock")
	s := serve(t, a, sock)

	conn, err := grpc.NewClient(
		"unix:"+sock,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  100 * time.Millisecond,
				Multiplier: 1.6,
				MaxDelay:   time.Second,
			},
			MinConnectTimeout: time.Second,
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	cfg := Config{
		TrustDomain: fakeagent.TrustDomain,
		IDPrefix:    "/app/",
		ClassName:   "workload-identity",
		KubeletPods: "/var/lib/kubelet/pods",
		Timeout:     timeout,
		RetryDelay:  20 * time.Millisecond,
		Tokens: map[string]string{
			"token-entra": "api://AzureADTokenExchange",
			"token-vault": "vault",
		},
	}
	logger := slog.New(slog.NewJSONHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p, err := New(cfg, delegated.NewDelegatedIdentityClient(conn), logger, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return p, a, sock, s
}

func request(uid, ns string, extra map[string]string) *csi.MountRequest {
	attrs := map[string]string{
		attrNamespace: ns,
		attrPodName:   "web-0",
		attrPodUID:    uid,

		attrClass:          "workload-identity",
		attrServiceAccount: "default",
	}
	maps.Copy(attrs, extra)
	b, _ := json.Marshal(attrs)
	return &csi.MountRequest{
		Attributes: string(b),
		TargetPath: "/var/lib/kubelet/pods/" + uid + "/volumes/kubernetes.io~csi/identity-files/mount",
	}
}

func files(r *csi.MountResponse) map[string]string {
	m := map[string]string{}
	for _, f := range r.GetFiles() {
		m[f.Path] = string(f.Contents)
	}
	return m
}

func TestDeliversFiveFiles(t *testing.T) {
	var log bytes.Buffer
	p, a, _, _ := setup(t, 2*time.Second, &log)
	a.Register(uidA, "shop-staging", "web.shop-staging.svc")
	r, err := p.Mount(context.Background(), request(uidA, "shop-staging", nil))
	if err != nil {
		t.Fatal(err)
	}
	f := files(r)
	if len(f) != 5 {
		t.Fatalf("got %d files", len(f))
	}
	pair, err := tls.X509KeyPair([]byte(f["tls.crt"]), []byte(f["tls.key"]))
	if err != nil {
		t.Fatal(err)
	}
	if name := pair.Leaf.Subject.CommonName; name != "shop-staging" {
		t.Errorf("CN is %q", name)
	}
	if err := pair.Leaf.VerifyHostname("web.shop-staging.svc"); err != nil {
		t.Error(err)
	}
	if id := pair.Leaf.URIs[0].String(); id != "spiffe://example.test/app/shop-staging" {
		t.Errorf("SPIFFE ID is %q", id)
	}

	for _, x := range r.Files {
		if x.Mode != 0o444 {
			t.Errorf("%s has mode %o", x.Path, x.Mode)
		}
	}
	for _, v := range r.ObjectVersion {
		if v.Version != "1" {
			t.Error("version reveals something about the content")
		}
	}
	// Nothing secret may be logged, even at debug level.
	for name, content := range f {
		for _, line := range strings.Split(strings.TrimSpace(content), "\n") {
			if len(line) > 30 && !strings.HasPrefix(line, "-----") && strings.Contains(log.String(), line) {
				t.Errorf("%s is in the log", name)
			}
		}
	}
}

// The pod and its SecretProviderClass control every attribute except those the
// kubelet sets. For an application, none of these may have any effect.
func TestApplicationSettingsAreIgnored(t *testing.T) {
	p, a, _, _ := setup(t, 2*time.Second, io.Discard)
	a.Register(uidA, "shop", "x")
	a.Register(uidB, "bank", "x")
	plain, err := p.Mount(context.Background(), request(uidA, "shop", nil))
	if err != nil {
		t.Fatal(err)
	}
	hostile, err := p.Mount(context.Background(), request(uidA, "shop", map[string]string{
		"audience":    "bank",
		"spiffeID":    "spiffe://example.test/app/bank",
		"selectors":   "k8s:pod-uid:" + uidB,
		"trustDomain": "evil",
		"objects":     "- type: jwt-svid\n  audience: [bank]\n  paths: [../../x]",
		"token-vault": "bank",
		"pod.uid":     uidB,
		"namespace":   "bank",
	}))
	if err != nil {
		t.Fatal(err)
	}
	x, y := files(plain), files(hostile)
	if len(x) != len(y) {
		t.Fatal("different files")
	}
	for k := range x {
		if x[k] != y[k] {
			t.Errorf("%s changed", k)
		}
	}
	for _, s := range a.Asked {
		if s != "pod-uid:"+uidA {
			t.Errorf("asked SPIRE for %s", s)
		}
	}
}

func TestAudienceHasTheNamespace(t *testing.T) {
	p, a, _, _ := setup(t, 2*time.Second, io.Discard)
	p.cfg.Tokens = map[string]string{"token": "app://{namespace}"}
	for uid, ns := range map[string]string{uidA: "shop", uidB: "bank"} {
		a.Register(uid, ns)
		r, err := p.Mount(context.Background(), request(uid, ns, map[string]string{"namespace": "evil"}))
		if err != nil {
			t.Fatal(err)
		}

		var claims struct{ Aud []string }
		payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(files(r)["token"], ".")[1])
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(claims.Aud, []string{"app://" + ns}) {
			t.Errorf("audience for %s is %q", ns, claims.Aud)
		}
	}
}

func TestEnvironmentsShareAnAudience(t *testing.T) {
	p, a, _, _ := setup(t, 2*time.Second, io.Discard)
	p.cfg.Tokens = map[string]string{"token": "app://{app}"}
	p.cfg.EnvironmentSuffix = "-staging"
	for uid, c := range map[string]struct{ ns, app string }{
		uidA: {"shop", "shop"},
		uidB: {"shop-staging", "shop"},

		"cccccccc-0000-4000-8000-000000000003": {"shop-staging-x", "shop-staging-x"},
		"dddddddd-0000-4000-8000-000000000004": {"shop-staging-staging", "shop-staging"},
	} {
		a.Register(uid, c.ns)
		r, err := p.Mount(context.Background(), request(uid, c.ns, map[string]string{
			"app":                "evil",
			"environment-suffix": "-x",
			"environmentSuffix":  "-x",
		}))
		if err != nil {
			t.Fatal(err)
		}

		var claims struct {
			Sub string
			Aud []string
		}
		payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(files(r)["token"], ".")[1])
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(claims.Aud, []string{"app://" + c.app}) {
			t.Errorf("audience for %s is %q", c.ns, claims.Aud)
		}
		if claims.Sub != "spiffe://example.test/app/"+c.ns {
			t.Errorf("SPIFFE ID for %s is %q", c.ns, claims.Sub)
		}
	}
}

func TestRejectsBadRequests(t *testing.T) {
	p, a, _, _ := setup(t, time.Second, io.Discard)
	a.Register(uidA, "shop")
	a.Register(uidB, "bank")
	other := request(uidA, "shop", nil)
	other.TargetPath = request(uidB, "bank", nil).TargetPath
	climb := request(uidA, "shop", nil)
	climb.TargetPath = "/var/lib/kubelet/pods/" + uidA + "/volumes/../../" + uidB + "/volumes/x"
	cases := map[string]*csi.MountRequest{
		"target of another pod": other,
		"path traversal":        climb,
		"empty":                 {},
		"not JSON":              {Attributes: "x"},
		"no uid":                request("", "shop", nil),
		"selector injected":     request("*", "shop", nil),
		"namespace climbs":      request(uidA, "../bank", nil),
		"namespace slash":       request(uidA, "shop/x", nil),
		"namespace query":       request(uidA, "shop?x", nil),
		"namespace newline":     request(uidA, "shop\n", nil),
	}
	for name, r := range cases {
		if resp, err := p.Mount(context.Background(), r); err == nil || resp != nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if len(a.Asked) != 0 {
		t.Error("SPIRE was asked for a rejected request")
	}
}

// A wrong answer from SPIRE must never reach a pod.
func TestRejectsWrongAnswers(t *testing.T) {
	type certResponse = *delegated.SubscribeToX509SVIDsResponse
	type tokenResponse = *delegated.FetchJWTSVIDsResponse

	// The agent reuses its answers, so a changed one must be a copy.
	cert := func(change func(*delegated.X509SVIDWithKey)) func(certResponse) {
		return func(r certResponse) {
			c := proto.CloneOf(r.X509Svids[0])
			change(c)
			r.X509Svids[0] = c
		}
	}
	token := func(change func(*types.JWTSVID)) func(tokenResponse) {
		return func(r tokenResponse) {
			c := proto.CloneOf(r.Svids[0])
			change(c)
			r.Svids[0] = c
		}
	}
	setToken := func(id string, audience []string, expires time.Time) func(tokenResponse) {
		return token(func(s *types.JWTSVID) { s.Token = fakeagent.Token(id, audience, expires) })
	}

	certs := map[string]func(certResponse){
		"two identities": func(r certResponse) { r.X509Svids = append(r.X509Svids, r.X509Svids[0]) },
		"wrong ID":       cert(func(s *delegated.X509SVIDWithKey) { s.X509Svid.Id.Path = "/app/bank" }),
		"wrong key":      cert(func(s *delegated.X509SVIDWithKey) { s.X509SvidKey = []byte("x") }),
		"no chain":       cert(func(s *delegated.X509SVIDWithKey) { s.X509Svid.CertChain = nil }),
	}

	good := "spiffe://example.test/app/shop"
	later := time.Now().Add(time.Hour)
	tokens := map[string]func(tokenResponse){
		"two tokens":     func(r tokenResponse) { r.Svids = append(r.Svids, r.Svids[0]) },
		"no token":       func(r tokenResponse) { r.Svids = nil },
		"wrong token ID": token(func(s *types.JWTSVID) { s.Id.Path = "/app/bank" }),
		"wrong subject":  setToken("spiffe://example.test/app/bank", []string{"vault"}, later),
		"wrong audience": setToken(good, []string{"other"}, later),
		"two audiences":  setToken(good, []string{"vault", "other"}, later),
		"expired":        setToken(good, []string{"vault"}, time.Now().Add(-time.Second)),
		"garbage":        token(func(s *types.JWTSVID) { s.Token = "x" }),
	}

	check := func(name string, set func(*fakeagent.Agent)) {
		t.Run(name, func(t *testing.T) {
			p, a, _, _ := setup(t, 150*time.Millisecond, io.Discard)
			p.cfg.Tokens = map[string]string{"token-vault": "vault"}
			a.Register(uidA, "shop")
			set(a)

			if r, err := p.Mount(context.Background(), request(uidA, "shop", nil)); err == nil || r != nil {
				t.Error("accepted")
			}
		})
	}
	for n, f := range certs {
		check(n, func(a *fakeagent.Agent) { a.ChangeCert = f })
	}
	for n, f := range tokens {
		check(n, func(a *fakeagent.Agent) { a.ChangeToken = f })
	}
	check("unknown CA", func(a *fakeagent.Agent) { a.Bundle = fakeagent.New().Bundle })
	check("registered to another namespace", func(a *fakeagent.Agent) { a.Register(uidA, "bank") })
}

func claims(t *testing.T, token string) (sub string, aud []string) {
	t.Helper()
	var c struct {
		Sub string
		Aud []string
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err == nil {
		err = json.Unmarshal(payload, &c)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c.Sub, c.Aud
}

// classSetup gives a provider that lets the class choose the audience.
func classSetup(t *testing.T, pattern string) (*Provider, *fakeagent.Agent) {
	t.Helper()
	p, a, _, _ := setup(t, 2*time.Second, io.Discard)
	cfg := p.cfg
	cfg.Tokens = map[string]string{"token": "app://{namespace}"}
	cfg.AudiencePattern = pattern
	p, err := New(cfg, p.agent, p.log, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	a.Register(uidA, "shop-staging")
	return p, a
}

func TestAudienceFromTheClass(t *testing.T) {
	for name, c := range map[string]struct {
		pattern string
		extra   map[string]string
		want    string
	}{
		"class":      {`app://[a-z-]+`, map[string]string{"audience": "app://shop"}, "app://shop"},
		"absent":     {`app://[a-z-]+`, nil, "app://shop-staging"},
		"no pattern": {"", map[string]string{"audience": "app://shop"}, "app://shop-staging"},
		"ignored":    {"", map[string]string{"audience": ""}, "app://shop-staging"},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := classSetup(t, c.pattern)
			extra := map[string]string{"type": "custom"}
			maps.Copy(extra, c.extra)
			r, err := p.Mount(context.Background(), request(uidA, "shop-staging", extra))
			if err != nil {
				t.Fatal(err)
			}
			if _, aud := claims(t, files(r)["token"]); !slices.Equal(aud, []string{c.want}) {
				t.Errorf("audience is %q", aud)
			}
		})
	}
}

func TestRefusesOtherAudiences(t *testing.T) {
	for pattern, values := range map[string][]string{
		`app://[a-z]+`:      {"", "vault", "app://shop\n", "\napp://shop", "xapp://shop", "app://shop/x"},
		`app://a|app://b`:   {"app://ax", "xapp://b"},
		`.*`:                {""},
		`(?m)app://[a-z]+$`: {"app://shop\nvault"},
	} {
		p, a := classSetup(t, pattern)
		for _, value := range values {
			r, err := p.Mount(context.Background(), request(uidA, "shop-staging", map[string]string{
				"type":     "custom",
				"audience": value,
				"other":    "do-not-repeat",
			}))
			if err == nil || r != nil {
				t.Errorf("%q was accepted by %q", value, pattern)
				continue
			}
			if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "audience parameter") {
				t.Errorf("unclear error for %q: %v", value, err)
			}
			if strings.Contains(err.Error(), "do-not-repeat") {
				t.Error("the error repeats other attributes")
			}
		}
		if len(a.Asked) != 0 {
			t.Error("SPIRE was asked for a rejected request")
		}
	}
}

func TestApplicationTypeIgnoresSubjectAndAudience(t *testing.T) {
	for name, extra := range map[string]map[string]string{
		"absent":       {},
		"app":          {"type": "app"},
		"empty":        {"type": ""},
		"unknown":      {"type": "other"},
		"wrong case":   {"type": "Custom"},
		"with a space": {"type": "custom "},
	} {
		t.Run(name, func(t *testing.T) {
			p, a := classSetup(t, `app://[a-z-]+`)
			extra["subject"] = "worker"
			extra["audience"] = "not allowed"
			r, err := p.Mount(context.Background(), request(uidA, "shop-staging", extra))
			if err != nil {
				t.Fatal(err)
			}
			sub, aud := claims(t, files(r)["token"])
			if sub != "spiffe://example.test/app/shop-staging" {
				t.Errorf("SPIFFE ID is %q", sub)
			}
			if !slices.Equal(aud, []string{"app://shop-staging"}) {
				t.Errorf("audience is %q", aud)
			}

			a.SetID(uidA, fakeagent.TrustDomain, "/app/shop-staging/worker")
			p.cfg.Timeout = 150 * time.Millisecond
			if r, err := p.Mount(context.Background(), request(uidA, "shop-staging", extra)); err == nil || r != nil {
				t.Error("a registered sub-ID was accepted")
			}
		})
	}
}

func TestCustomTypeIDs(t *testing.T) {
	const own = fakeagent.TrustDomain
	for name, c := range map[string]struct {
		domain, path string
		ok           bool
	}{
		"namespace":              {own, "/app/shop", true},
		"below the namespace":    {own, "/app/shop/worker", true},
		"longest name":           {own, "/app/shop/" + strings.Repeat("a", 63), true},
		"another namespace":      {own, "/app/bank", false},
		"below another":          {own, "/app/bank/worker", false},
		"longer namespace":       {own, "/app/shopx", false},
		"below longer namespace": {own, "/app/shopx/worker", false},
		"nested":                 {own, "/app/shop/a/b", false},
		"trailing slash":         {own, "/app/shop/", false},
		"climbs":                 {own, "/app/shop/..", false},
		"not a name":             {own, "/app/shop/A", false},
		"name too long":          {own, "/app/shop/" + strings.Repeat("a", 64), false},
		"other prefix":           {own, "/other/shop/worker", false},
		"other trust domain":     {"evil.test", "/app/shop", false},
		"other domain, below":    {"evil.test", "/app/shop/worker", false},
	} {
		t.Run(name, func(t *testing.T) {
			p, a, _, _ := setup(t, 2*time.Second, io.Discard)
			if !c.ok {
				p.cfg.Timeout = 300 * time.Millisecond
			}
			a.Register(uidA, "shop")
			a.SetID(uidA, c.domain, c.path)
			// The subject differs, as it does for a running pod after a change.
			r, err := p.Mount(context.Background(), request(uidA, "shop", map[string]string{
				"type":    "custom",
				"subject": "changed",
			}))
			if !c.ok {
				if err == nil || r != nil {
					t.Error("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			f := files(r)
			pair, err := tls.X509KeyPair([]byte(f["tls.crt"]), []byte(f["tls.key"]))
			if err != nil {
				t.Fatal(err)
			}
			want := "spiffe://" + c.domain + c.path
			if id := pair.Leaf.URIs[0].String(); id != want {
				t.Errorf("certificate has %q", id)
			}
			for _, file := range []string{"token-entra", "token-vault"} {
				if sub, _ := claims(t, f[file]); sub != want {
					t.Errorf("%s has %q", file, sub)
				}
			}
		})
	}
}

// Both IDs are allowed, but the certificate and the token must have the same.
func TestIDChangesDuringARequest(t *testing.T) {
	p, a, _, _ := setup(t, 2*time.Second, io.Discard)
	p.cfg.Tokens = map[string]string{"token": "vault"}
	a.Register(uidA, "shop")
	const changed = "spiffe://example.test/app/shop/worker"
	calls := 0
	a.ChangeToken = func(r *delegated.FetchJWTSVIDsResponse) {
		if calls++; calls == 1 {
			c := proto.CloneOf(r.Svids[0])
			c.Id.Path = "/app/shop/worker"
			c.Token = fakeagent.Token(changed, []string{"vault"}, time.Now().Add(time.Hour))
			r.Svids[0] = c
		}
	}
	r, err := p.Mount(context.Background(), request(uidA, "shop", map[string]string{"type": "custom"}))
	if err != nil {
		t.Fatal(err)
	}
	if sub, _ := claims(t, files(r)["token"]); sub != "spiffe://example.test/app/shop" || calls != 2 {
		t.Errorf("got %q after %d calls", sub, calls)
	}
}

func TestClassName(t *testing.T) {
	p, a, _, _ := setup(t, 2*time.Second, io.Discard)
	a.Register(uidA, "shop")
	for name, c := range map[string]struct {
		class, account string
		ok             bool
	}{
		"shared":                  {"workload-identity", "runner", true},
		"shared, no account":      {"workload-identity", "", true},
		"the service account's":   {"runner", "runner", true},
		"someone else's":          {"runner", "job", false},
		"longer than the account": {"runner-x", "runner", false},
		"no account":              {"runner", "", false},
		"neither":                 {"", "", false},
		"no class":                {"", "runner", false},
	} {
		for _, kind := range []string{"app", "custom"} {
			asked := len(a.Asked)
			r, err := p.Mount(context.Background(), request(uidA, "shop", map[string]string{
				"type":             kind,
				attrClass:          c.class,
				attrServiceAccount: c.account,
			}))
			if c.ok {
				if err != nil {
					t.Errorf("%s, %s: %v", name, kind, err)
				}
				continue
			}
			if r != nil || status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "service account") {
				t.Errorf("%s, %s: unclear or no error: %v", name, kind, err)
			}
			if len(a.Asked) != asked {
				t.Errorf("%s, %s: SPIRE was asked", name, kind)
			}
		}
	}

	// The attribute is not there at all.
	req := request(uidA, "shop", map[string]string{attrClass: "runner"})
	var attrs map[string]string
	if err := json.Unmarshal([]byte(req.Attributes), &attrs); err != nil {
		t.Fatal(err)
	}
	delete(attrs, attrServiceAccount)
	b, _ := json.Marshal(attrs)
	req.Attributes = string(b)
	if r, err := p.Mount(context.Background(), req); err == nil || r != nil {
		t.Error("accepted without a service account")
	}
}

func TestWaitsForRegistration(t *testing.T) {
	p, a, _, _ := setup(t, 5*time.Second, io.Discard)
	p.cfg.RetryDelay = time.Minute // it must not need a second attempt
	time.AfterFunc(700*time.Millisecond, func() { a.Register(uidA, "shop") })
	if _, err := p.Mount(context.Background(), request(uidA, "shop", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestUnregisteredPodGetsNothing(t *testing.T) {
	var log bytes.Buffer
	p, a, _, _ := setup(t, 300*time.Millisecond, &log)
	a.Register(uidB, "shop") // same namespace, other pod
	start := time.Now()
	r, err := p.Mount(context.Background(), request(uidA, "shop", nil))
	if err == nil || r != nil {
		t.Fatal("identity delivered")
	}
	if status.Code(err) != codes.Internal {
		t.Fatal("the kubelet would keep the empty folder after this error code")
	}
	if !strings.Contains(log.String(), "SPIRE has no identity for this pod") {
		t.Error("the log does not give the reason")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("did not stop at its time limit")
	}
}

func TestSurvivesAgentRestart(t *testing.T) {
	p, a, sock, s := setup(t, 8*time.Second, io.Discard)
	a.Register(uidA, "shop")
	if _, err := p.Mount(context.Background(), request(uidA, "shop", nil)); err != nil {
		t.Fatal(err)
	}

	s.Stop()
	if p.Ready(t.Context()) == nil {
		t.Error("ready without an agent")
	}
	result := make(chan error, 1)
	go func() {
		_, err := p.Mount(context.Background(), request(uidA, "shop", nil))
		result <- err
	}()
	time.Sleep(time.Second)
	serve(t, a, sock)

	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := p.Ready(t.Context()); err != nil {
		t.Error(err)
	}
}

// Many pods at once, with failing calls: every pod gets its own identity only.
func TestManyPodsStayIsolated(t *testing.T) {
	p, a, _, _ := setup(t, 20*time.Second, io.Discard)
	a.ErrorRate = 0.05
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			ns := fmt.Sprintf("app-%d", i)
			uid := fmt.Sprintf("%s%02x", uidA[:34], i)
			a.Register(uid, ns)
			for range 5 {
				r, err := p.Mount(context.Background(), request(uid, ns, nil))
				if err != nil {
					t.Error(err)
					return
				}
				f := files(r)
				pair, err := tls.X509KeyPair([]byte(f["tls.crt"]), []byte(f["tls.key"]))
				if err != nil || pair.Leaf.URIs[0].Path != "/app/"+ns {
					t.Errorf("%s got a wrong certificate", ns)
				}
			}
		})
	}
	wg.Wait()
}

func TestConfigIsChecked(t *testing.T) {
	ok := Config{
		TrustDomain: "x",
		IDPrefix:    "/app/",
		ClassName:   "c",
		KubeletPods: "/p",
		Timeout:     1,
		RetryDelay:  1,
	}
	cases := map[string]func(*Config){
		"trust domain": func(c *Config) { c.TrustDomain = "" },
		"prefix":       func(c *Config) { c.IDPrefix = "app" },
		"class name":   func(c *Config) { c.ClassName = "" },
		"replaces key": func(c *Config) { c.Tokens = map[string]string{"tls.key": "a"} },
		"climbs":       func(c *Config) { c.Tokens = map[string]string{"../a": "a"} },
		"no audience":  func(c *Config) { c.Tokens = map[string]string{"a": ""} },
	}
	for name, change := range cases {
		c := ok
		change(&c)
		if _, err := New(c, nil, slog.Default(), prometheus.NewRegistry()); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, suffix := range []string{"staging", "-", "-staging-", "-Staging", "-a.b", "-a/b", "-staging\n"} {
		c := ok
		c.EnvironmentSuffix = suffix
		if _, err := New(c, nil, slog.Default(), prometheus.NewRegistry()); err == nil {
			t.Errorf("suffix %q was accepted", suffix)
		}
	}
	one := map[string]string{"a": "a"}
	for _, pattern := range []string{"(", "a)|(b", `\Qa`} {
		c := ok
		c.Tokens, c.AudiencePattern = one, pattern
		if _, err := New(c, nil, slog.Default(), prometheus.NewRegistry()); err == nil {
			t.Errorf("pattern %q was accepted", pattern)
		}
	}
	for _, tokens := range []map[string]string{nil, {"a": "a", "b": "b"}} {
		c := ok
		c.Tokens, c.AudiencePattern = tokens, "a"
		if _, err := New(c, nil, slog.Default(), prometheus.NewRegistry()); err == nil {
			t.Errorf("a pattern with %d tokens was accepted", len(tokens))
		}
	}
}
