// soak runs the upstream Secrets Store CSI Driver and the compiled provider
// together for a long time, plays the kubelet and the applications, and
// injects failures. It needs root for the mounts: run it with unshare -m.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"uuid"

	"github.com/container-storage-interface/spec/lib/go/csi"
	delegated "github.com/spiffe/spire-api-sdk/proto/spire/api/agent/delegatedidentity/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ssv1 "sigs.k8s.io/secrets-store-csi-driver/apis/v1"
	secretsstore "sigs.k8s.io/secrets-store-csi-driver/pkg/secrets-store"

	"github.com/Codebucket-Solutions/SPIRE-CSI-Provider/internal/fakeagent"
)

var (
	total  = flag.Duration("for", time.Hour, "test length")
	speed  = flag.Float64("speed", 1, "divides all lifetimes and intervals, for a quick check")
	npods  = flag.Int("pods", 76, "pods on the node")
	binary = flag.String("provider", "", "provider binary")
	wait   = flag.Duration("rotation-poll-interval", 0, "upstream driver setting")
	dir    = flag.String("dir", "", "empty working folder")
)

var (
	published      atomic.Int64
	firstFailed    atomic.Int64
	renewals       atomic.Int64
	unmountRetries atomic.Int64

	reads    atomic.Int64
	expired  atomic.Int64
	wrong    atomic.Int64
	mismatch atomic.Int64
	failures atomic.Int64

	// Set during the injected long outage, until every pod had time to recover.
	outage atomic.Bool

	mu       sync.Mutex
	lowest   = time.Hour
	slowest  time.Duration
	problems []string
)

// d shortens a real duration to the speed of the test.
func d(x time.Duration) time.Duration {
	return time.Duration(float64(x) / *speed)
}

func problem(format string, args ...any) {
	failures.Add(1)
	mu.Lock()
	defer mu.Unlock()
	if len(problems) < 20 {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type env struct {
	agent *fakeagent.Agent
	node  csi.NodeClient
	pods  string
}

func (e *env) target(uid string) string {
	return e.pods + "/" + uid + "/volumes/kubernetes.io~csi/identity-files/mount"
}

func (e *env) publish(ns, name, uid string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	_, err := e.node.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{
		VolumeId:   "csi-" + uid,
		TargetPath: e.target(uid),
		Readonly:   true,
		VolumeCapability: &csi.VolumeCapability{
			AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}},
			AccessMode: &csi.VolumeCapability_AccessMode{
				Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_WRITER,
			},
		},
		VolumeContext: map[string]string{
			"secretProviderClass":                    "workload-identity",
			"audience":                               "hostile",
			"objects":                                "hostile",
			"csi.storage.k8s.io/pod.name":            name,
			"csi.storage.k8s.io/pod.namespace":       ns,
			"csi.storage.k8s.io/pod.uid":             uid,
			"csi.storage.k8s.io/ephemeral":           "true",
			"csi.storage.k8s.io/serviceAccount.name": "default",
		},
	})
	return err
}

func (e *env) unpublish(uid string) error {
	_, err := e.node.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{
		VolumeId:   "csi-" + uid,
		TargetPath: e.target(uid),
	})
	return err
}

// life is one pod from start to deletion.
func (e *env) life(ctx context.Context, ns string, i int) {
	uid := uuid.NewV4().String()
	name := fmt.Sprintf("web-%d", i)
	must(os.MkdirAll(filepath.Dir(e.target(uid)), 0o750))

	time.AfterFunc(d(rand.N(6*time.Second)), func() {
		e.agent.Register(uid, ns)
	})
	if !e.firstMount(ctx, ns, name, uid) {
		return
	}

	// The pod now has an address, so its service name follows.
	time.AfterFunc(d(5*time.Second), func() {
		e.agent.Register(uid, ns, "web."+ns+".svc")
	})

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		e.app(stop, ns, uid)
	}()
	e.renew(ctx, ns, name, uid)
	close(stop)
	<-done

	e.unmount(uid)
	e.agent.Remove(uid)
}

func (e *env) firstMount(ctx context.Context, ns, name, uid string) bool {
	start := time.Now()
	for {
		err := e.publish(ns, name, uid)
		if err == nil {
			break
		}
		firstFailed.Add(1)

		// The kubelet keeps the folder after these errors (isFinalError).
		switch status.Code(err) {
		case codes.Canceled, codes.DeadlineExceeded, codes.Unavailable, codes.ResourceExhausted, codes.Aborted:
		default:
			_ = os.Remove(e.target(uid))
		}

		time.Sleep(d(2 * time.Second))
		if ctx.Err() != nil {
			return false
		}
	}

	published.Add(1)
	if !outage.Load() {
		mu.Lock()
		slowest = max(slowest, time.Since(start))
		mu.Unlock()
	}
	return true
}

// renew repeats the mount every 61 to 90 seconds, as measured on a real kubelet.
func (e *env) renew(ctx context.Context, ns, name, uid string) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d(61*time.Second + rand.N(29*time.Second))):
		}
		if err := e.publish(ns, name, uid); err != nil {
			problem("renewal call returned an error: %v", err)
		}
		renewals.Add(1)
	}
}

// unmount repeats a failed unmount, as the kubelet does.
func (e *env) unmount(uid string) {
	for try := 1; ; try++ {
		err := e.unpublish(uid)
		if err == nil {
			break
		}
		unmountRetries.Add(1)
		if try == 5 {
			problem("unmount: %v", err)
			break
		}
		time.Sleep(time.Second)
	}
	if _, err := os.Stat(e.target(uid)); !os.IsNotExist(err) {
		problem("volume left behind")
	}
}

// app reads its files all the time, as an application that never caches would.
func (e *env) app(stop chan struct{}, ns, uid string) {
	folder := e.target(uid)
	id := "spiffe://" + fakeagent.TrustDomain + "/app/" + ns
	for {
		select {
		case <-stop:
			return
		case <-time.After(d(time.Second)):
		}
		reads.Add(1)
		checkCertificate(folder, ns, id)
		checkToken(folder+"/token-entra", "api://AzureADTokenExchange", id)
		checkToken(folder+"/token-vault", "vault", id)
	}
}

func checkCertificate(folder, ns, id string) {
	pair, err := readPair(folder)
	if err != nil {
		problem("certificate and key: %v", err)
		return
	}
	if len(pair.Leaf.URIs) != 1 || pair.Leaf.URIs[0].String() != id || pair.Leaf.Subject.CommonName != ns {
		wrong.Add(1)
		problem("wrong certificate identity")
	}

	ca, _ := os.ReadFile(folder + "/ca.crt")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		problem("CA file is not valid")
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil && !outage.Load() {
		problem("certificate: %v", err)
	}
}

// readPair tries again when the files change between the two reads.
func readPair(folder string) (tls.Certificate, error) {
	for try := 0; ; try++ {
		pair, err := tls.LoadX509KeyPair(folder+"/tls.crt", folder+"/tls.key")
		if err == nil || errors.Is(err, os.ErrNotExist) || try == 3 {
			return pair, err
		}
		mismatch.Add(1)
	}
}

func checkToken(file, audience, id string) {
	raw, err := os.ReadFile(file)
	parts := strings.Split(string(raw), ".")
	if err != nil || len(parts) != 3 {
		problem("%s is not valid", file)
		return
	}
	var claims struct {
		Sub string
		Aud []string
		Exp int64
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(payload, &claims)
	if claims.Sub != id || !slices.Equal(claims.Aud, []string{audience}) {
		wrong.Add(1)
		problem("wrong token")
	}

	if outage.Load() {
		return
	}
	left := time.Until(time.Unix(claims.Exp, 0))
	if left <= 0 {
		expired.Add(1)
	}
	mu.Lock()
	lowest = min(lowest, left)
	mu.Unlock()
}

func main() {
	flag.Parse()
	must(os.MkdirAll(*dir+"/p", 0o700))
	e := &env{agent: fakeagent.New(), pods: *dir + "/pods"}
	e.agent.TokenLife = d(5 * time.Minute)
	e.agent.CertLife = d(10 * time.Minute)
	e.agent.ErrorRate = 0.01

	var agent *grpc.Server
	startAgent := func() {
		_ = os.Remove(*dir + "/admin.sock")
		l, err := net.Listen("unix", *dir+"/admin.sock")
		must(err)
		agent = grpc.NewServer()
		delegated.RegisterDelegatedIdentityServer(agent, e.agent)
		go agent.Serve(l)
	}
	startAgent()

	logs, err := os.Create(*dir + "/provider.log")
	must(err)
	var cmd *exec.Cmd
	startProvider := func() {
		cmd = exec.Command(*binary,
			"-socket", *dir+"/p/spire.sock",
			"-admin-socket", *dir+"/admin.sock",
			"-metrics-address", "127.0.0.1:18080",
			"-trust-domain", fakeagent.TrustDomain,
			"-kubelet-pods", e.pods,
			"-timeout", d(25*time.Second).String(),
			"-token", "token-entra=api://AzureADTokenExchange",
			"-token", "token-vault=vault",
		)
		cmd.Stdout, cmd.Stderr = logs, logs
		must(cmd.Start())
	}
	startProvider()
	time.Sleep(time.Second)

	fi, err := os.Stat(*dir + "/p/spire.sock")
	must(err)
	if fi.Mode().Perm() != 0o600 {
		problem("socket mode is %o", fi.Mode().Perm())
	}

	// Another user must not reach the socket, even with an open folder.
	must(os.Chmod(*dir, 0o755))
	must(os.Chmod(*dir+"/p", 0o755))
	connect := `import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])`
	out, err := exec.Command(
		"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
		"python3", "-c", connect, *dir+"/p/spire.sock",
	).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "Permission") {
		problem("socket check for another user: %v %s", err, out)
	}

	scheme := runtime.NewScheme()
	must(ssv1.AddToScheme(scheme))
	kube := fake.NewClientBuilder().WithScheme(scheme).Build()

	names := make([]string, *npods)
	for i := range names {
		names[i] = fmt.Sprintf("app-%d-staging", i)
	}
	for _, ns := range append(names, "no-parameters") {
		class := &ssv1.SecretProviderClass{
			ObjectMeta: metav1.ObjectMeta{Name: "workload-identity", Namespace: ns},
			Spec: ssv1.SecretProviderClassSpec{
				Provider:   "spire",
				Parameters: map[string]string{"version": "1"},
			},
		}
		if ns == "no-parameters" {
			class.Spec.Parameters = nil
		}
		must(kube.Create(context.Background(), class))
	}

	builder := secretsstore.NewPluginClientBuilder([]string{*dir + "/p"})
	driver := secretsstore.NewSecretsStoreDriver(
		"secrets-store.csi.k8s.io", "node", "unix://"+*dir+"/csi.sock",
		builder, kube, kube, true, d(*wait),
	)
	go driver.Run(context.Background())
	time.Sleep(time.Second)

	conn, err := grpc.NewClient(
		"unix:"+*dir+"/csi.sock",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	must(err)
	e.node = csi.NewNodeClient(conn)

	uid := uuid.NewV4().String()
	must(os.MkdirAll(filepath.Dir(e.target(uid)), 0o750))
	fmt.Println("object without parameters:", e.publish("no-parameters", "x", uid))
	e.busyUnmount(names[0])

	ctx, cancel := context.WithTimeout(context.Background(), *total)
	defer cancel()

	var wg sync.WaitGroup
	for i, ns := range names {
		wg.Go(func() {
			// One pod in four is replaced from time to time.
			for ctx.Err() == nil {
				c, stop := ctx, context.CancelFunc(func() {})
				if i%4 == 0 {
					c, stop = context.WithTimeout(ctx, d(4*time.Minute+rand.N(6*time.Minute)))
				}
				e.life(c, ns, i)
				stop()
			}
		})
	}

	start := time.Now()
	note := func(what string) {
		fmt.Printf("[%6s] %s\n", time.Since(start).Round(time.Second), what)
	}
	report := func() {
		mu.Lock()
		low, slow := lowest, slowest
		mu.Unlock()

		note(fmt.Sprintf("pods started=%d first-mount-retries=%d renewals=%d",
			published.Load(), firstFailed.Load(), renewals.Load()))
		note(fmt.Sprintf("reads=%d expired=%d wrong-identity=%d mismatched-pair(retried)=%d problems=%d",
			reads.Load(), expired.Load(), wrong.Load(), mismatch.Load(), failures.Load()))
		note(fmt.Sprintf("lowest-token-life=%s slowest-start=%s provider: %s",
			low.Round(time.Second), slow.Round(100*time.Millisecond), usage(cmd.Process.Pid)))
	}

	at := func(share float64, f func()) {
		time.AfterFunc(time.Duration(float64(*total)*share), f)
	}
	at(.20, func() {
		note("agent stopped for 15s")
		agent.Stop()
		time.Sleep(d(15 * time.Second))
		startAgent()
		note("agent back")
	})

	at(.35, func() {
		note("provider restarted (3s)")
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		time.Sleep(d(3 * time.Second))
		startProvider()
	})

	at(.50, func() {
		note("provider killed (3s)")
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		time.Sleep(d(3 * time.Second))
		startProvider()
	})

	at(.65, func() {
		note("LONG OUTAGE: agent stopped for 7m, longer than a token lives")
		outage.Store(true)
		agent.Stop()
		time.Sleep(d(7 * time.Minute))
		startAgent()
		note("agent back; every pod must be fresh again within 2m")
		time.Sleep(d(2 * time.Minute))
		outage.Store(false)
	})

	tick := time.NewTicker(*total / 12)
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		close(finished)
	}()
	for run := true; run; {
		select {
		case <-tick.C:
			report()
		case <-finished:
			run = false
		}
	}
	report()
	_ = cmd.Process.Signal(syscall.SIGTERM)

	m, _ := os.ReadFile("/proc/self/mountinfo")
	fmt.Println("unmounts repeated:", unmountRetries.Load())
	fmt.Println("mounts left:", strings.Count(string(m), *dir+"/pods"))

	secretsInLog := 0
	b, _ := os.ReadFile(*dir + "/provider.log")
	for _, bad := range []string{"PRIVATE KEY", "BEGIN CERT", "e30."} {
		secretsInLog += strings.Count(string(b), bad)
	}
	fmt.Println("credentials in provider log:", secretsInLog)

	for _, p := range problems {
		fmt.Println("PROBLEM:", p)
	}
	if failures.Load()+expired.Load()+wrong.Load()+int64(secretsInLog) > 0 {
		fmt.Println("RESULT: FAIL")
		os.Exit(1)
	}
	fmt.Println("RESULT: PASS")
}

// busyUnmount checks that a volume that could not be unmounted while in use is
// cleaned up by the next try.
func (e *env) busyUnmount(ns string) {
	uid := uuid.NewV4().String()
	must(os.MkdirAll(filepath.Dir(e.target(uid)), 0o750))
	e.agent.Register(uid, ns)
	for try := 0; ; try++ { // a call may meet an injected failure
		err := e.publish(ns, "busy", uid)
		if err == nil {
			break
		}
		if try == 5 {
			must(err)
		}
	}

	open, err := os.Open(e.target(uid) + "/tls.crt")
	must(err)
	if e.unpublish(uid) == nil {
		problem("a volume in use was unmounted")
	}
	must(open.Close())

	if err := e.unpublish(uid); err != nil {
		problem("a busy volume was not cleaned up by the next try: %v", err)
	}
	if _, err := os.Stat(e.target(uid)); !os.IsNotExist(err) {
		problem("a busy volume was left behind")
	}
}

// usage gives the memory and the number of open files of a process.
func usage(pid int) string {
	memory := "stopped"
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for line := range strings.Lines(string(b)) {
		if strings.HasPrefix(line, "VmRSS:") {
			memory = strings.Join(strings.Fields(line)[1:], "")
		}
	}
	files, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	return fmt.Sprintf("memory=%s files=%d", memory, len(files))
}
