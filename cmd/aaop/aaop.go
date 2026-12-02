package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/github/artifact-attestations-opa-provider/internal/app"
	"github.com/github/artifact-attestations-opa-provider/pkg/authn"
	"github.com/github/artifact-attestations-opa-provider/pkg/cainjector"
	"github.com/github/artifact-attestations-opa-provider/pkg/fetcher"
	"github.com/github/artifact-attestations-opa-provider/pkg/metrics"
	"github.com/github/artifact-attestations-opa-provider/pkg/provider"
	"github.com/open-policy-agent/frameworks/constraint/pkg/apis/externaldata/v1beta1"
	"github.com/open-policy-agent/frameworks/constraint/pkg/externaldata"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
)

var (
	noPGI                = flag.Bool("no-public-good", false, "disable public good sigstore instance")
	certsDir             = flag.String("certs", "", "Directory to where TLS certs are stored")
	trustDomains         = flag.String("trust-domain", "", "comma separated trust domains to use")
	tufRepo              = flag.String("tuf-repo", "", "URL to TUF repository")
	tufRoot              = flag.String("tuf-root", "", "Path to a root.json used to initialize TUF repository")
	tufTargets           = flag.String("tuf-targets", "", "Comma separated list of targets to load as trust roots")
	ns                   = flag.String("namespace", "", "namespace the pod runs in")
	ips                  = flag.String("image-pull-secret", "", "the imagePullSecret to use for private registries")
	keychainRefresh      = flag.Duration("keychain-refresh-interval", 5*time.Minute, "how often the registry keychain is rebuilt in the background")
	port                 = flag.String("port", "8080", "port to listen to")
	metricsPort          = flag.String("metrics-port", "9090", "port to listen to for metrics")
	bundleMaxAttempts    = flag.Int("bundle-max-attempts", 3, "max attempts to fetch a bundle")
	bundleTimeout        = flag.Duration("bundle-timeout", 3*time.Second, "timeout for a single attempt to fetch a bundle")
	bundleDelay          = flag.Duration("bundle-delay", 0, "delay between attempts to fetch a bundle")
	bundleRetryThrottled = flag.Bool("bundle-retry-throttled", false, "retry registry throttling (HTTP 429) in-line instead of failing fast")
	bundleMaxSize        = flag.Int64("bundle-max-size", 10<<20, "max bytes read from a referrer layer when decoding a bundle")

	registryDialTimeout           = flag.Duration("registry-dial-timeout", 0, "override TCP dial timeout to the registry; 0 derives it from bundle-timeout")
	registryTLSHandshakeTimeout   = flag.Duration("registry-tls-handshake-timeout", 0, "override TLS handshake timeout to the registry; 0 derives it from bundle-timeout")
	registryResponseHeaderTimeout = flag.Duration("registry-response-header-timeout", 0, "override wait for the registry's response headers; 0 derives it from bundle-timeout")

	registryDialKeepAlive       = flag.Duration("registry-dial-keep-alive", 10*time.Second, "TCP keep-alive period for registry connections, keeping pooled connections warm; 0 uses Go's default keep-alive period (~15s)")
	registryIdleConnTimeout     = flag.Duration("registry-idle-conn-timeout", 10*time.Second, "how long an idle registry connection is kept in the pool before being closed; 0 means no limit")
	registryMaxIdleConns        = flag.Int("registry-max-idle-conns", 25, "max idle registry connections retained across all hosts; 0 means unlimited")
	registryMaxIdleConnsPerHost = flag.Int("registry-max-idle-conns-per-host", 25, "max idle registry connections retained per host; 0 uses the net/http default of 2")

	registryTrace = flag.Bool("registry-trace", true, "emit HTTP connection-phase timings on fetch failures")

	updateCABundle          = flag.Bool("update-ca-bundle", false, "regularly update the Provider's caBundle field")
	caBundleRefreshInterval = flag.Duration("ca-bundle-refresh-interval", time.Hour, "how often the Provider's caBundle field is refreshed")
)

const (
	certName                   = "tls.crt"
	keyName                    = "tls.key"
	servingCertRefreshInterval = 30 * time.Second
)

type transport struct {
	p *provider.Provider
}

func init() {
	log.SetFlags(log.LstdFlags | log.Lshortfile | log.LUTC)
	opts := slog.HandlerOptions{Level: slog.LevelInfo}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &opts)))
}

func main() {
	var kc *authn.KeyChainProvider
	var v provider.Verifier
	var err error

	flag.Parse()
	err = configureRegistryPool(*registryDialKeepAlive, *registryIdleConnTimeout,
		*registryMaxIdleConns, *registryMaxIdleConnsPerHost)
	if err != nil {
		log.Fatal(err)
	}
	err = configureBundleFetcher(*bundleMaxAttempts, *bundleTimeout, *bundleDelay,
		*registryDialTimeout, *registryTLSHandshakeTimeout, *registryResponseHeaderTimeout)
	if err != nil {
		log.Fatal(err)
	}
	if err := configureBundleLimits(*bundleMaxSize); err != nil {
		log.Fatal(err)
	}
	fetcher.RetryThrottled = *bundleRetryThrottled
	fetcher.TraceEnabled = *registryTrace

	// Publish the effective fetch configuration as a config-info gauge, reading
	// the values after configureBundleFetcher has applied them so the metric
	// reflects what is actually in force. Emitted before the metrics server
	// starts serving so it is present on first scrape.
	metrics.SetConfigInfo(fetcher.Timeout, fetcher.MaxAttempts, fetcher.Delay, fetcher.RetryThrottled)

	var vCfg = app.VerifierCfg{
		TufRoot: *tufRoot,
		TufRepo: *tufRepo,
		UsePGI:  !*noPGI,
	}

	if *tufTargets != "" {
		var targets = []string{}
		tmp := strings.Split(*tufTargets, ",")

		for _, t := range tmp {
			candidate := strings.TrimSpace(t)
			if candidate == "" {
				continue
			}
			targets = append(targets, candidate)
		}
		vCfg.TufTargets = targets
	}

	if *trustDomains != "" {
		var tds []string
		tmp := strings.Split(*trustDomains, ",")

		for _, t := range tmp {
			candidate := strings.TrimSpace(t)
			if candidate == "" {
				continue
			}
			tds = append(tds, candidate)
		}
		vCfg.TrustDomains = tds
	}

	if v, err = app.CreateVerifier(&vCfg); err != nil {
		log.Fatal(err)
	}

	// Start the metrics server
	go func() {
		var mm = http.NewServeMux()
		mm.Handle("/metrics", promhttp.Handler())

		var promSrv = &http.Server{
			Addr:              fmt.Sprintf(":%s", *metricsPort),
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			ReadHeaderTimeout: 10 * time.Second,
			Handler:           mm,
		}
		slog.Info("starting Prometheus metrics server",
			"url", promSrv.Addr)
		if err := promSrv.ListenAndServe(); err != nil {
			log.Fatalf("failed to start metrics server: %v", err)
		}
	}()

	// Handle signals gracefully to avoid dropping requests during Pod shutdown
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	var servingTrust *cainjector.ServingTrust
	if *updateCABundle {
		client, err := getK8sClient()
		if err != nil {
			log.Fatalf("failed to create Kubernetes client: %v", err)
		}

		bundlePath := filepath.Join(*certsDir, "ca.crt")
		servingTrust = &cainjector.ServingTrust{Client: client, BundlePath: bundlePath}
		if err := cainjector.Start(ctx, client, bundlePath, *caBundleRefreshInterval); err != nil {
			log.Fatalf("failed to start CA bundle updater: %v", err)
		}
	}

	kc = authn.NewKeyChainProvider(*ns, []string{*ips}, *keychainRefresh)
	// Build the keychain once and refresh it periodically in the background so
	// requests never pay the keychain construction cost on their critical path.
	kc.Start(ctx)
	var p = provider.New(v, kc, &fetcher.DefaultBundleFetcher{})
	var t = transport{
		p: p,
	}
	var sm = http.NewServeMux()
	sm.HandleFunc("/", t.validate)
	sm.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tlsConfig, err := servingTLSConfig(ctx, *certsDir, servingTrust)
	if err != nil {
		stop()
		log.Fatalf("failed to load serving TLS certificate: %v", err)
	}
	var srv = &http.Server{
		Addr:              fmt.Sprintf(":%s", *port),
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		Handler:           sm,
		TLSConfig:         tlsConfig,
	}

	slog.Info("starting server",
		"url", srv.Addr)

	if err = run(ctx, srv); err != nil {
		stop()
		log.Fatalf("failed to start HTTP server: %v", err)
	}

	slog.Info("shutting down server")
	ctxShutDown, cancel := context.WithTimeout(context.Background(), 5*time.Second)

	if err = srv.Shutdown(ctxShutDown); err != nil {
		cancel()
		stop()
		log.Fatalf("server shutdown failed: %v", err)
	}
	cancel()
	stop()
	slog.Info("server shut down gracefully")
}

func configureBundleFetcher(maxAttempts int, timeout, delay time.Duration,
	dialTimeout, tlsHandshakeTimeout, responseHeaderTimeout time.Duration) error {
	if maxAttempts < 1 {
		return errors.New("bundle-max-attempts must be greater than zero")
	}
	if timeout <= 0 {
		return errors.New("bundle-timeout must be greater than zero")
	}
	if delay < 0 {
		return errors.New("bundle-delay must not be negative")
	}
	// The registry connection-phase timeouts are overrides: 0 means "derive
	// from bundle-timeout". Only negative values are rejected. An override may
	// exceed bundle-timeout — consistent with the derived 250ms floor, we let an
	// operator keep a usable connection-setup timeout even when it is larger
	// than the per-attempt budget (the attempt context simply fires first).
	// Setting a per-attempt budget that small is treated as operator error, not
	// something to guard against here.
	for _, o := range []struct {
		name  string
		value time.Duration
	}{
		{"registry-dial-timeout", dialTimeout},
		{"registry-tls-handshake-timeout", tlsHandshakeTimeout},
		{"registry-response-header-timeout", responseHeaderTimeout},
	} {
		if o.value < 0 {
			return fmt.Errorf("%s must not be negative", o.name)
		}
	}

	fetcher.MaxAttempts = maxAttempts
	fetcher.Timeout = timeout
	fetcher.Delay = delay
	fetcher.DialTimeoutOverride = dialTimeout
	fetcher.TLSHandshakeTimeoutOverride = tlsHandshakeTimeout
	fetcher.ResponseHeaderTimeoutOverride = responseHeaderTimeout
	// Rebuild the shared registry transport now that Timeout and the overrides
	// are set, so its connection-phase timeouts track the per-attempt budget.
	fetcher.ConfigureTransport()
	return nil
}

// configureBundleLimits validates the bundle size cap and applies it to the
// fetcher package var. The cap must be positive: a zero or negative limit would
// reject every bundle rather than disable the check.
func configureBundleLimits(maxSize int64) error {
	if maxSize <= 0 {
		return errors.New("bundle-max-size must be greater than zero")
	}

	fetcher.MaxBundleSize = maxSize

	return nil
}

// configureRegistryPool validates the registry connection-pool tuning flags and
// applies them to the fetcher package vars. It deliberately does not rebuild the
// shared transport itself: call it before configureBundleFetcher, whose
// ConfigureTransport() applies these values and the fetch-budget timeouts in a
// single rebuild.
//
// Zero is accepted for every value; only negatives are rejected. Zero's meaning
// differs by field: dialKeepAlive is a net.Dialer.KeepAlive (not an
// http.Transport field), so 0 selects Go's default keep-alive period (~15s);
// idleConnTimeout=0 and maxIdleConns=0 mean "no limit"; maxIdleConnsPerHost=0
// selects net/http's default of 2.
func configureRegistryPool(dialKeepAlive, idleConnTimeout time.Duration, maxIdleConns, maxIdleConnsPerHost int) error {
	for _, d := range []struct {
		name  string
		value time.Duration
	}{
		{"registry-dial-keep-alive", dialKeepAlive},
		{"registry-idle-conn-timeout", idleConnTimeout},
	} {
		if d.value < 0 {
			return fmt.Errorf("%s must not be negative", d.name)
		}
	}
	for _, c := range []struct {
		name  string
		value int
	}{
		{"registry-max-idle-conns", maxIdleConns},
		{"registry-max-idle-conns-per-host", maxIdleConnsPerHost},
	} {
		if c.value < 0 {
			return fmt.Errorf("%s must not be negative", c.name)
		}
	}

	fetcher.DialKeepAlive = dialKeepAlive
	fetcher.IdleConnTimeout = idleConnTimeout
	fetcher.MaxIdleConns = maxIdleConns
	fetcher.MaxIdleConnsPerHost = maxIdleConnsPerHost
	return nil
}

func servingTLSConfig(ctx context.Context, dir string, trust *cainjector.ServingTrust) (*tls.Config, error) {
	certFile := filepath.Join(dir, certName)
	keyFile := filepath.Join(dir, keyName)
	var current atomic.Pointer[tls.Certificate]

	reload := func() error {
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
		now := time.Now()
		if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
			return fmt.Errorf("serving TLS certificate is outside its validity period: %s to %s",
				pair.Leaf.NotBefore, pair.Leaf.NotAfter)
		}
		previous := current.Load()
		if previous != nil && slices.EqualFunc(previous.Certificate, pair.Certificate, bytes.Equal) {
			return nil
		}
		if trust != nil {
			if err := trust.Prepare(ctx, &pair); err != nil {
				return err
			}
		}
		current.Store(&pair)
		slog.Info("loaded serving TLS certificate",
			"serial", pair.Leaf.SerialNumber.String(), "not_after", pair.Leaf.NotAfter)
		return nil
	}
	if err := reload(); err != nil {
		return nil, err
	}

	// Kubernetes rotates Secret volumes by swapping a symlink. Reopen the paths on each tick.
	ticker := time.NewTicker(servingCertRefreshInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := reload(); err != nil {
					slog.Error("failed to reload serving TLS certificate; keeping previous pair",
						"error", err)
				}
			}
		}
	}()

	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return current.Load(), nil
		},
	}, nil
}

// run starts the HTTP server and blocks until either the context has been cancelled
// or ListenAndServeTLS returns an error.
func run(ctx context.Context, srv *http.Server) error {
	errChan := make(chan error, 1)
	go func() {
		// Leave the static certificate empty so GetCertificate also handles clients without SNI.
		errChan <- srv.ListenAndServeTLS("", "")
	}()

	select {
	case err := <-errChan:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		return nil
	}
}

// validate intercepts an external data request from OPA Gatekeeper to
// validate a pod.
func (t *transport) validate(w http.ResponseWriter, r *http.Request) {
	var resp *externaldata.ProviderResponse

	// only accept POST requests
	if r.Method != http.MethodPost {
		sendResponse(w, provider.ErrorResponse("only POST is allowed"))
		return
	}

	// read request body
	requestBody, err := io.ReadAll(r.Body)
	if err != nil {
		sendResponse(w, provider.ErrorResponse(fmt.Sprintf("unable to read request body: %v", err)))
		return
	}

	// parse request body
	var providerRequest externaldata.ProviderRequest
	err = json.Unmarshal(requestBody, &providerRequest)
	if err != nil {
		sendResponse(w, provider.ErrorResponse(fmt.Sprintf("unable to unmarshal request body: %v", err)))
		return
	}

	resp = t.p.Validate(r.Context(), &providerRequest)

	sendResponse(w, resp)
}

func sendResponse(w http.ResponseWriter, r *externaldata.ProviderResponse) {
	if r.Response.SystemError == "" {
		// #nosec G706
		slog.Debug("writing response",
			"num_items", len(r.Response.Items))
	} else {
		// #nosec G706
		slog.Error("writing response",
			"system_error", r.Response.SystemError,
			"num_items", len(r.Response.Items))
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(r); err != nil {
		slog.Error("failed writing HTTP response",
			"error", err)
	}
}

func getK8sClient() (*dynamic.DynamicClient, error) {
	if err := v1beta1.AddToScheme(scheme.Scheme); err != nil {
		return nil, err
	}

	clusterConfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}

	unstructuredClient, err := dynamic.NewForConfig(clusterConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create in-cluster kubernetes client: %w", err)
	}

	return unstructuredClient, nil
}
