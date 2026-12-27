// Package provider answers mount requests from the Secrets Store CSI Driver
// with the SPIFFE identity that SPIRE has assigned to the pod.
//
// The pod is identified only by what the kubelet reports. Every other setting
// in a request comes from the pod or its namespace and is ignored, except the
// type of its SecretProviderClass and, for type custom, the token audience when
// the operator allows it.
package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	delegated "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

const (
	attrNamespace      = "csi.storage.k8s.io/pod.namespace"
	attrPodName        = "csi.storage.k8s.io/pod.name"
	attrPodUID         = "csi.storage.k8s.io/pod.uid"
	attrServiceAccount = "csi.storage.k8s.io/serviceAccount.name"
	attrClass          = "secretProviderClass" // the class the driver loaded

	// From the class or the pod's volume attributes.
	attrType     = "type"
	attrAudience = "audience"

	// Only the pod mounts the volume, and its user ID is not known here.
	fileMode = 0o444

	// Object versions are stored in Kubernetes, so they must not reveal
	// anything about the credentials.
	objectVersion = "1"
)

var (
	uidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	namespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	fileNamePattern  = regexp.MustCompile(`^[a-z0-9][-.a-z0-9]{0,62}$`)
	suffixPattern    = regexp.MustCompile(`^-[-a-z0-9]*[a-z0-9]$`)
)

// Version is set when a release is built.
var Version = "0.0.0"

// Config is set by the operator.
type Config struct {
	TrustDomain       string
	IDPrefix          string            // for example /app/
	ClassName         string            // the SecretProviderClass any pod of a namespace may use
	Tokens            map[string]string // file name to audience, which may contain {namespace} and {app}
	EnvironmentSuffix string            // for example -staging; {app} is the namespace without it
	AudiencePattern   string            // audiences a custom class or pod may choose; empty allows none
	KubeletPods       string            // for example /var/lib/kubelet/pods
	Timeout           time.Duration     // longest time spent on one request
	RetryDelay        time.Duration     // first delay between attempts
}

// Provider implements the Secrets Store CSI Driver provider API.
type Provider struct {
	csi.UnimplementedCSIDriverProviderServer
	cfg      Config
	agent    delegated.DelegatedIdentityClient
	log      *slog.Logger
	requests *prometheus.CounterVec
	duration prometheus.Histogram
	allowed  *regexp.Regexp // audiences on request; nil ignores the parameter
}

func New(
	cfg Config,
	agent delegated.DelegatedIdentityClient,
	log *slog.Logger,
	reg prometheus.Registerer,
) (*Provider, error) {
	if cfg.TrustDomain == "" {
		return nil, errors.New("a trust domain is required")
	}
	if !strings.HasPrefix(cfg.IDPrefix, "/") || !strings.HasSuffix(cfg.IDPrefix, "/") {
		return nil, errors.New("the ID prefix must start and end with /")
	}
	if cfg.ClassName == "" {
		return nil, errors.New("a class name is required")
	}
	if !path.IsAbs(cfg.KubeletPods) || cfg.Timeout <= 0 || cfg.RetryDelay <= 0 {
		return nil, errors.New("the kubelet pods path must be absolute and the times positive")
	}
	// No namespace starts with -, so removing the suffix never leaves {app} empty.
	if cfg.EnvironmentSuffix != "" && !suffixPattern.MatchString(cfg.EnvironmentSuffix) {
		return nil, errors.New("the environment suffix must start with - and be part of a namespace")
	}
	reserved := []string{"tls.crt", "tls.key", "ca.crt"}
	for name, audience := range cfg.Tokens {
		if !fileNamePattern.MatchString(name) || slices.Contains(reserved, name) || audience == "" {
			return nil, fmt.Errorf("invalid token file %q", name)
		}
	}

	var allowed *regexp.Regexp
	if cfg.AudiencePattern != "" {
		// Checked alone first, so that a stray ) cannot escape the anchors.
		if _, err := regexp.Compile(cfg.AudiencePattern); err != nil {
			return nil, fmt.Errorf("invalid audience pattern: %w", err)
		}
		var err error
		if allowed, err = regexp.Compile("^(?:" + cfg.AudiencePattern + ")$"); err != nil {
			return nil, fmt.Errorf("invalid audience pattern: %w", err)
		}
		if len(cfg.Tokens) != 1 {
			return nil, errors.New("an audience pattern needs exactly one token")
		}
	}

	requests := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "spire_csi_provider_requests_total",
		Help: "Mount and renewal requests by result.",
	}, []string{"result"})
	duration := prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "spire_csi_provider_request_duration_seconds",
		Help:    "Time to answer a request.",
		Buckets: []float64{.01, .05, .1, .5, 1, 5, 10, 20, 30},
	})
	for _, c := range []prometheus.Collector{requests, duration} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	for _, result := range []string{"ok", "rejected", "error"} {
		requests.WithLabelValues(result)
	}

	return &Provider{
		cfg:      cfg,
		agent:    agent,
		log:      log,
		requests: requests,
		duration: duration,
		allowed:  allowed,
	}, nil
}

func (p *Provider) Version(context.Context, *csi.VersionRequest) (*csi.VersionResponse, error) {
	return &csi.VersionResponse{
		Version:        "v1alpha1",
		RuntimeName:    "spire-csi-provider",
		RuntimeVersion: Version,
	}, nil
}

type pod struct {
	namespace, name, uid string
}

// class is what the SecretProviderClass of a request decides.
type class struct {
	custom   bool   // type custom, which also accepts <namespace>/<name>
	audience string // replaces the configured one; empty keeps it
}

// Mount returns the complete set of files, or an error and no files at all.
// On an error during renewal the driver keeps the files the pod already has.
func (p *Provider) Mount(ctx context.Context, req *csi.MountRequest) (*csi.MountResponse, error) {
	start := time.Now()
	defer func() { p.duration.Observe(time.Since(start).Seconds()) }()

	who, attrs, err := p.identifyPod(req)
	if err != nil {
		return nil, p.reject(p.log, err)
	}
	log := p.log.With("namespace", who.namespace, "pod", who.name, "pod_uid", who.uid)
	settings, err := p.readClass(attrs)
	if err != nil {
		return nil, p.reject(log, err)
	}

	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()

	// The kubelet repeats a failed renewal only after 60 to 90 seconds, so short
	// interruptions are retried here.
	delay := p.cfg.RetryDelay
	var last error
	for attempt := 1; ; attempt++ {
		files, err := p.fetch(ctx, who, settings)
		if err == nil {
			p.requests.WithLabelValues("ok").Inc()
			if attempt > 1 {
				log.Info("identity delivered after retries", "attempts", attempt, "last_error", last)
			}
			return response(files), nil
		}

		// Running out of time must not hide the reason for the earlier failures.
		if last == nil || ctx.Err() == nil {
			last = err
		}

		select {
		case <-time.After(delay):
			delay = min(delay*2, time.Second)
			continue
		case <-ctx.Done():
		}

		p.requests.WithLabelValues("error").Inc()
		log.Error("identity not delivered", "attempts", attempt, "error", last)
		// The code matters. After a timeout or Unavailable the kubelet keeps the
		// empty target folder, and the driver can then take it for a finished
		// mount, so the application would start without files. After Internal
		// the kubelet removes the folder and starts again.
		return nil, status.Errorf(codes.Internal, "no identity for pod %s/%s", who.namespace, who.name)
	}
}

func (p *Provider) reject(log *slog.Logger, err error) error {
	p.requests.WithLabelValues("rejected").Inc()
	log.Warn("request rejected", "reason", err.Error())
	return status.Error(codes.InvalidArgument, err.Error())
}

// Ready checks that the agent answers and accepts this provider as a delegate.
func (p *Provider) Ready(ctx context.Context) error {
	_, err := p.bundle(ctx)
	return err
}

// identifyPod uses only values that the kubelet overwrites, so a pod or a
// SecretProviderClass cannot supply its own. It also returns all attributes.
func (p *Provider) identifyPod(req *csi.MountRequest) (pod, map[string]string, error) {
	var attrs map[string]string
	if err := json.Unmarshal([]byte(req.GetAttributes()), &attrs); err != nil {
		return pod{}, nil, errors.New("attributes are not valid")
	}
	who := pod{
		namespace: attrs[attrNamespace],
		name:      attrs[attrPodName],
		uid:       attrs[attrPodUID],
	}
	if !namespacePattern.MatchString(who.namespace) {
		return pod{}, nil, errors.New("pod namespace is missing or not valid")
	}
	if !uidPattern.MatchString(who.uid) {
		return pod{}, nil, errors.New("pod UID is missing or not valid")
	}

	// If podInfoOnMount is ever turned off, a pod can forge the attributes above.
	// It can never choose the target path.
	target := req.GetTargetPath()
	volumes := p.cfg.KubeletPods + "/" + who.uid + "/volumes/"
	if path.Clean(target) != target || !strings.HasPrefix(target, volumes) {
		return pod{}, nil, errors.New("target path does not belong to the pod")
	}
	return who, attrs, nil
}

// readClass checks that the pod may use its class and returns what the class
// decides. The pod's volume attributes override the parameters of the class,
// but not the values that the kubelet sets.
func (p *Provider) readClass(attrs map[string]string) (class, error) {
	// So that a pod cannot use the class meant for another service account.
	name := attrs[attrClass]
	if name != p.cfg.ClassName && (name == "" || name != attrs[attrServiceAccount]) {
		return class{}, fmt.Errorf("the SecretProviderClass must be named %s or after the pod's service account", p.cfg.ClassName)
	}

	// Anything but custom is an application, whose other parameters are ignored,
	// so that a mistake in them never stops renewals.
	if attrs[attrType] != "custom" {
		return class{}, nil
	}
	audience, set := attrs[attrAudience]
	if p.allowed == nil || !set {
		return class{custom: true}, nil
	}
	if audience == "" || !p.allowed.MatchString(audience) {
		return class{}, errors.New("the audience parameter of the SecretProviderClass is not allowed")
	}
	return class{custom: true, audience: audience}, nil
}

// allows reports whether a pod may have the ID that SPIRE registered for it. The
// subject parameter is not compared: a running pod keeps its registered ID.
func (p *Provider) allows(id, namespace string, custom bool) bool {
	own := "spiffe://" + p.cfg.TrustDomain + p.cfg.IDPrefix + namespace
	if id == own {
		return true
	}
	name, below := strings.CutPrefix(id, own+"/")
	return custom && below && namespacePattern.MatchString(name)
}

func (p *Provider) fetch(ctx context.Context, who pod, settings class) (map[string][]byte, error) {
	selectors := []*types.Selector{{Type: "k8s", Value: "pod-uid:" + who.uid}}

	// First, because this call waits until SPIRE has registered a new pod.
	// Every token must have the ID of the certificate. If the ID changes in
	// between, this attempt fails and the next one reads both again.
	certs, key, id, err := p.certificate(ctx, selectors, who.namespace, settings.custom)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	bundle, err := p.bundle(ctx)
	if err != nil {
		return nil, fmt.Errorf("CA bundle: %w", err)
	}
	if err := verify(certs, bundle); err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}

	files := map[string][]byte{
		"tls.crt": encodeCerts(certs),
		"tls.key": key,
		"ca.crt":  encodeCerts(bundle),
	}
	placeholders := strings.NewReplacer(
		"{namespace}", who.namespace,
		"{app}", strings.TrimSuffix(who.namespace, p.cfg.EnvironmentSuffix),
	)
	for name, audience := range p.cfg.Tokens {
		audience = placeholders.Replace(audience)
		if settings.audience != "" {
			audience = settings.audience // New allows only one token in this case
		}
		token, err := p.token(ctx, selectors, id, audience)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		files[name] = []byte(token)
	}
	return files, nil
}

func (p *Provider) certificate(
	ctx context.Context,
	selectors []*types.Selector,
	namespace string,
	custom bool,
) ([]*x509.Certificate, []byte, string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends the subscription

	stream, err := p.agent.SubscribeToX509SVIDs(ctx, &delegated.SubscribeToX509SVIDsRequest{
		Selectors: selectors,
	})
	if err != nil {
		return nil, nil, "", err
	}
	update, err := stream.Recv()
	if err != nil {
		return nil, nil, "", err
	}
	for len(update.GetX509Svids()) == 0 {
		if update, err = stream.Recv(); err != nil {
			return nil, nil, "", fmt.Errorf("SPIRE has no identity for this pod: %w", err)
		}
	}

	if n := len(update.GetX509Svids()); n != 1 {
		return nil, nil, "", fmt.Errorf("expected one identity, got %d", n)
	}
	svid := update.GetX509Svids()[0]
	id := spiffeID(svid.GetX509Svid().GetId())
	if !p.allows(id, namespace, custom) {
		return nil, nil, "", errors.New("SPIRE returned a different identity")
	}

	var certs []*x509.Certificate
	for _, raw := range svid.GetX509Svid().GetCertChain() {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, nil, "", errors.New("certificate cannot be parsed")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 || len(certs[0].URIs) != 1 || certs[0].URIs[0].String() != id {
		return nil, nil, "", errors.New("certificate has a different identity")
	}

	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: svid.GetX509SvidKey()})
	if _, err := tls.X509KeyPair(encodeCerts(certs), key); err != nil {
		return nil, nil, "", errors.New("private key does not match the certificate")
	}
	return certs, key, id, nil
}

func (p *Provider) bundle(ctx context.Context) ([]*x509.Certificate, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := p.agent.SubscribeToX509Bundles(ctx, &delegated.SubscribeToX509BundlesRequest{})
	if err != nil {
		return nil, err
	}
	update, err := stream.Recv()
	if err != nil {
		return nil, err
	}

	certs, err := x509.ParseCertificates(update.GetCaCertificates()["spiffe://"+p.cfg.TrustDomain])
	if err != nil || len(certs) == 0 {
		return nil, errors.New("no CA certificate for the trust domain")
	}
	return certs, nil
}

func (p *Provider) token(
	ctx context.Context,
	selectors []*types.Selector,
	id, audience string,
) (string, error) {
	resp, err := p.agent.FetchJWTSVIDs(ctx, &delegated.FetchJWTSVIDsRequest{
		Selectors: selectors,
		Audience:  []string{audience},
	})
	if err != nil {
		return "", err
	}
	if len(resp.GetSvids()) != 1 {
		return "", fmt.Errorf("expected one token, got %d", len(resp.GetSvids()))
	}
	svid := resp.GetSvids()[0]

	parts := strings.Split(svid.GetToken(), ".")
	if len(parts) != 3 {
		return "", errors.New("token is not valid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("token is not valid")
	}

	var claims struct {
		Subject  string          `json:"sub"`
		Audience json.RawMessage `json:"aud"`
		Expires  int64           `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", errors.New("token is not valid")
	}

	// A token may give one audience as text or several as a list.
	var audiences []string
	if json.Unmarshal(claims.Audience, &audiences) != nil {
		audiences = make([]string, 1)
		if json.Unmarshal(claims.Audience, &audiences[0]) != nil {
			return "", errors.New("token is not valid")
		}
	}

	switch {
	case spiffeID(svid.GetId()) != id || claims.Subject != id:
		return "", errors.New("token has a different identity")
	case !slices.Equal(audiences, []string{audience}):
		return "", errors.New("token has a different audience")
	case time.Now().Unix() >= claims.Expires:
		return "", errors.New("token has expired")
	}
	return svid.GetToken(), nil
}

func verify(certs, bundle []*x509.Certificate) error {
	roots := x509.NewCertPool()
	for _, c := range bundle {
		roots.AddCert(c)
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}

	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

func response(files map[string][]byte) *csi.MountResponse {
	resp := &csi.MountResponse{}
	for name, content := range files {
		resp.Files = append(resp.Files, &csi.File{
			Path:     name,
			Mode:     fileMode,
			Contents: content,
		})
		resp.ObjectVersion = append(resp.ObjectVersion, &csi.ObjectVersion{
			Id:      name,
			Version: objectVersion,
		})
	}
	return resp
}

func spiffeID(id *types.SPIFFEID) string {
	return "spiffe://" + id.GetTrustDomain() + id.GetPath()
}

func encodeCerts(certs []*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return out.Bytes()
}
