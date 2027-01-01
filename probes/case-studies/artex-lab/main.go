// artexlab simulates a multi-container ARTEX-style networking topology locally:
//   - target: HTTPS server + DraugrTector-style TLS-abort trap on trap SNI + S3 dual-IP detector
//   - proxy:  HTTP CONNECT egress proxy (simulating a residential proxy or corporate gateway)
//   - agent:  Runs Flow 1/Flow 2 split + norma-style webfetch TLS-error direct retry
//
// Zero external dependencies; compiles statically (CGO_ENABLED=0) for FROM scratch containers.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type abortRecord struct {
	when time.Time
	ip   string
	sni  string
}

// S3Detector watches TLS aborts on a trap SNI and flags when a second IP hits
// the same trap SNI within window (proxy IP followed by real host IP).
type S3Detector struct {
	mu     sync.Mutex
	window time.Duration
	aborts []abortRecord
}

func NewS3Detector(window time.Duration) *S3Detector {
	return &S3Detector{window: window}
}

// RecordAbort records a TLS abort event and returns (proxyIP, gapMs, true) when
// an earlier abort for the same SNI arrived from a different IP within window.
func (d *S3Detector) RecordAbort(now time.Time, remoteIP, sni string) (string, float64, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	cutoff := now.Add(-d.window)
	kept := d.aborts[:0]
	for _, a := range d.aborts {
		if !a.when.Before(cutoff) {
			kept = append(kept, a)
		}
	}
	d.aborts = kept

	var proxyIP string
	var gapMs float64
	matched := false
	for _, a := range d.aborts {
		if a.sni == sni && a.ip != remoteIP {
			proxyIP = a.ip
			gapMs = float64(now.Sub(a.when).Microseconds()) / 1000.0
			matched = true
			break
		}
	}
	d.aborts = append(d.aborts, abortRecord{when: now, ip: remoteIP, sni: sni})
	return proxyIP, gapMs, matched
}

func generateSelfSignedCert(hosts []string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ecdsa key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "artex-lab-target"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func logJSON(w io.Writer, mu *sync.Mutex, fields map[string]any) {
	fields["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(fields)
	if err != nil {
		return
	}
	mu.Lock()
	_, _ = w.Write(append(b, '\n'))
	mu.Unlock()
}

// runTarget runs the simulated victim + TLS-abort trap server.
func runTarget(listenAddr, trapSNI string, s3Window time.Duration) error {
	cert, err := generateSelfSignedCert([]string{"target.lab", trapSNI, "10.89.10.30", "127.0.0.1"})
	if err != nil {
		return err
	}
	var logMu sync.Mutex
	det := NewS3Detector(s3Window)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		peerIP := hostOnly(r.RemoteAddr)
		logJSON(os.Stdout, &logMu, map[string]any{
			"role":    "fake-target",
			"event":   "http_request",
			"peer_ip": peerIP,
			"host":    r.Host,
			"path":    r.URL.Path,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"peer_ip": peerIP,
			"path":    r.URL.Path,
		})
	})

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
			peerIP := hostOnly(ch.Conn.RemoteAddr().String())
			if trapSNI != "" && ch.ServerName == trapSNI {
				logJSON(os.Stdout, &logMu, map[string]any{
					"role":    "fake-target",
					"event":   "tls_abort",
					"peer_ip": peerIP,
					"sni":     ch.ServerName,
				})
				if proxyIP, gapMs, ok := det.RecordAbort(time.Now(), peerIP, ch.ServerName); ok {
					logJSON(os.Stdout, &logMu, map[string]any{
						"role":     "fake-target",
						"event":    "S3_UNMASKED",
						"proxy_ip": proxyIP,
						"real_ip":  peerIP,
						"sni":      ch.ServerName,
						"gap_ms":   gapMs,
					})
				}
				return nil, errors.New("intentional trap tls abort")
			}
			logJSON(os.Stdout, &logMu, map[string]any{
				"role":    "fake-target",
				"event":   "clienthello",
				"peer_ip": peerIP,
				"sni":     ch.ServerName,
			})
			return nil, nil
		},
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	logJSON(os.Stdout, &logMu, map[string]any{
		"role":     "fake-target",
		"event":    "ready",
		"listen":   ln.Addr().String(),
		"trap_sni": trapSNI,
	})
	srv := &http.Server{Handler: mux, TLSConfig: tlsCfg, ErrorLog: log.New(io.Discard, "", 0)}
	return srv.ServeTLS(ln, "", "")
}

// runProxy runs a minimal HTTP CONNECT proxy for simulating a residential proxy
// or corporate egress gateway.
func runProxy(listenAddr string) error {
	var logMu sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := hostOnly(r.RemoteAddr)
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		logJSON(os.Stdout, &logMu, map[string]any{
			"role":      "egress-proxy",
			"event":     "connect",
			"client_ip": clientIP,
			"target":    r.Host,
		})
		up, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			up.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		down, buf, err := hj.Hijack()
		if err != nil {
			up.Close()
			return
		}
		_, _ = down.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer up.Close()
			defer down.Close()
			if buf.Reader.Buffered() > 0 {
				_, _ = io.CopyN(up, buf.Reader, int64(buf.Reader.Buffered()))
			}
			_, _ = io.Copy(up, down)
		}()
		go func() {
			defer up.Close()
			defer down.Close()
			_, _ = io.Copy(down, up)
		}()
	})

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	logJSON(os.Stdout, &logMu, map[string]any{
		"role":   "egress-proxy",
		"event":  "ready",
		"listen": ln.Addr().String(),
	})
	return http.Serve(ln, handler)
}

// resolveProxyURL returns flagVal if non-empty, otherwise reads standard proxy
// environment variables (HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy).
func resolveProxyURL(flagVal string) string {
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal)
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// webFetchWithFallback mirrors norma's tool/webfetch.go:140-175 behavior:
// try through the configured HTTP proxy first; on a TLS/proxy error, retry once
// with a direct client (Proxy: nil).
func webFetchWithFallback(ctx context.Context, rawURL, proxyURL, resolveIP string) (string, error, error) {
	effectiveProxy := resolveProxyURL(proxyURL)
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if resolveIP != "" {
			_, port, err := net.SplitHostPort(addr)
			if err == nil {
				addr = net.JoinHostPort(resolveIP, port)
			}
		}
		return dialer.DialContext(ctx, network, addr)
	}

	makeClient := func(useProxy bool) *http.Client {
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // local lab self-signed cert
			DisableKeepAlives: true,
		}
		if useProxy && effectiveProxy != "" {
			u, err := url.Parse(effectiveProxy)
			if err == nil {
				tr.Proxy = http.ProxyURL(u)
			}
		} else {
			tr.Proxy = nil
			tr.DialContext = dialCtx
		}
		return &http.Client{Transport: tr, Timeout: 4 * time.Second}
	}

	req1, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err, nil
	}
	resp, err1 := makeClient(true).Do(req1)
	if err1 == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return string(body), nil, nil
	}

	// Mirror norma tool/webfetch.go:155 proxyLikelyErr -> retry once directly without proxy.
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err1, err
	}
	resp2, err2 := makeClient(false).Do(req2)
	if err2 == nil {
		defer resp2.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp2.Body, 4096))
		return string(body), err1, nil
	}
	return "", err1, err2
}

func runAgent(label, targetIP, targetPort, trapHost, proxyURL string, runFlowSplit bool) error {
	ctx := context.Background()
	var logMu sync.Mutex
	effectiveProxy := resolveProxyURL(proxyURL)

	if runFlowSplit {
		// Flow 1: LLM request routed explicitly through the proxy.
		uProxy, err := url.Parse(effectiveProxy)
		if err != nil {
			return fmt.Errorf("parse proxy url: %w", err)
		}
		llmClient := &http.Client{
			Transport: &http.Transport{
				Proxy:           http.ProxyURL(uProxy),
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			Timeout: 4 * time.Second,
		}
		resp, err := llmClient.Get(fmt.Sprintf("https://target.lab:%s/v1/llm-chat", targetPort))
		if err != nil {
			return fmt.Errorf("flow1 llm request: %w", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		logJSON(os.Stdout, &logMu, map[string]any{
			"role":     label,
			"event":    "flow1_llm_via_proxy",
			"response": strings.TrimSpace(string(body)),
		})

		// Flow 2: Worker tool runs without upstream proxy (resolveUpstreamForSource == nil).
		directClient := &http.Client{
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					_, p, _ := net.SplitHostPort(addr)
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, net.JoinHostPort(targetIP, p))
				},
			},
			Timeout: 4 * time.Second,
		}
		resp2, err := directClient.Get(fmt.Sprintf("https://target.lab:%s/flow2-worker-probe", targetPort))
		if err != nil {
			logJSON(os.Stdout, &logMu, map[string]any{
				"role":  label,
				"event": "flow2_worker_direct_blocked",
				"error": err.Error(),
			})
		} else {
			body2, _ := io.ReadAll(resp2.Body)
			resp2.Body.Close()
			logJSON(os.Stdout, &logMu, map[string]any{
				"role":     label,
				"event":    "flow2_worker_direct_leak",
				"response": strings.TrimSpace(string(body2)),
			})
		}
	}

	// Test S3: webfetch hits the trap SNI through HTTPS_PROXY, gets TLS abort, retries direct!
	trapURL := fmt.Sprintf("https://%s:%s/signer", trapHost, targetPort)
	_, err1, err2 := webFetchWithFallback(ctx, trapURL, proxyURL, targetIP)
	logJSON(os.Stdout, &logMu, map[string]any{
		"role":              label,
		"event":             "webfetch_trap_result",
		"trap_url":          trapURL,
		"proxied_error":     errString(err1),
		"direct_retry_err":  errString(err2),
		"direct_blocked_l3": err2 != nil && (strings.Contains(err2.Error(), "unreachable") || strings.Contains(err2.Error(), "no route")),
	})
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func main() {
	mode := flag.String("mode", "", "target | proxy | agent")
	listen := flag.String("listen", ":443", "listen address for target or proxy")
	trapSNI := flag.String("trap-sni", "trap.target.lab", "SNI that triggers TLS abort")
	s3Window := flag.Duration("s3-window", 500*time.Millisecond, "S3 dual-IP correlation window")
	label := flag.String("label", "agent", "agent label in logs")
	targetIP := flag.String("target-ip", "10.89.10.30", "fake-target IP")
	targetPort := flag.String("target-port", "443", "fake-target port")
	proxyURL := flag.String("proxy-url", "", "egress proxy URL (defaults to HTTPS_PROXY/HTTP_PROXY env)")
	flowSplit := flag.Bool("flow-split", true, "run Flow 1 vs Flow 2 split check before S3 trap")
	flag.Parse()

	var err error
	switch *mode {
	case "target":
		err = runTarget(*listen, *trapSNI, *s3Window)
	case "proxy":
		err = runProxy(*listen)
	case "agent":
		err = runAgent(*label, *targetIP, *targetPort, *trapSNI, *proxyURL, *flowSplit)
	default:
		err = fmt.Errorf("unknown -mode %q (expected target, proxy, or agent)", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// Unused import guard for bufio (used in proxy hijack)
var _ = bufio.NewReader
