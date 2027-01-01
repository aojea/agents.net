package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
	"github.com/a2aproject/a2a-go/v2/a2aclient/agentcard"
)

func main() {
	keylogPath := flag.String("keylog", "", "optional path to write TLS 1.3 NSS Key Log secrets")
	flag.Parse()

	if err := run(context.Background(), *keylogPath, os.Stdout); err != nil {
		log.Fatalf("probe failed: %v", err)
	}
}

func run(ctx context.Context, keylogPath string, out io.Writer) error {
	var keylogBuf bytes.Buffer
	var keylogWriter io.Writer = &keylogBuf
	if keylogPath != "" {
		f, err := os.OpenFile(keylogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("open keylog file: %w", err)
		}
		defer f.Close()
		keylogWriter = io.MultiWriter(&keylogBuf, f)
	}

	serverTLS, clientTLS, err := GenerateLoopbackTLS(keylogWriter)
	if err != nil {
		return err
	}

	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate biscuit root key: %w", err)
	}

	cardSigner, cardVerifier, err := NewCardSignerPair("a2a-card-ec256-1")
	if err != nil {
		return err
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		return fmt.Errorf("listen tls: %w", err)
	}
	defer ln.Close()

	baseURL := "https://" + ln.Addr().String()
	invokeURL := baseURL + "/a2a"

	now := time.Now().UTC()
	var clockOffset atomic.Int64
	nowFn := func() time.Time {
		return now.Add(time.Duration(clockOffset.Load()))
	}

	srv := &http.Server{
		Handler:           NewA2AHandler(invokeURL, rootPub, cardSigner, nowFn),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("a2a server error: %v", err)
		}
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: clientTLS},
	}

	// 1. Live A2A Agent Card discovery + JWS verification over TLS 1.3.
	fmt.Fprintln(out, "=== 1. Live A2A v1.0 Signed Agent Card Discovery (TLS 1.3) ===")
	resolver := &agentcard.Resolver{
		Client:   httpClient,
		Verifier: cardVerifier,
	}
	card, err := resolver.Resolve(ctx, baseURL)
	if err != nil {
		return fmt.Errorf("resolve signed agent card: %w", err)
	}
	cardSummary, err := json.MarshalIndent(map[string]any{
		"protocolVersion":     a2a.Version,
		"name":                card.Name,
		"supportedInterfaces": card.SupportedInterfaces,
		"securitySchemes":     card.SecuritySchemes,
		"skills":              []string{card.Skills[0].ID, card.Skills[1].ID},
		"jwsSignaturesCount":  len(card.Signatures),
		"jwsVerified":         true,
	}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "card_url=%s/.well-known/agent-card.json\n%s\n\n", baseURL, cardSummary)

	// 2. Mint broad Block 0 Biscuit -> attenuate offline to Block 1 -> test real A2A calls.
	fmt.Fprintln(out, "=== 2. Real Eclipse Biscuit v2 Offline Attenuation over A2A JSON-RPC ===")
	rootRaw, err := MintRootToken(rootPriv, "orchestrator-agent-a", []string{"code-review", "deploy-prod"}, now.Add(time.Hour))
	if err != nil {
		return err
	}
	attenuatedRaw, err := AttenuateOffline(rootRaw, "code-review", "org/app", now.Add(5*time.Minute))
	if err != nil {
		return err
	}
	tamperedRaw := TamperToken(attenuatedRaw)
	fmt.Fprintf(out, "block0_root_bytes=%d (allows: code-review, deploy-prod; ttl=60m)\n", len(rootRaw))
	fmt.Fprintf(out, "block1_attenuated_bytes=%d (offline append: skill=code-review, repo=org/app; ttl=5m; issuer_roundtrips=0)\n\n", len(attenuatedRaw))

	cases := []struct {
		label      string
		token      string
		skill      string
		repo       string
		timeOffset time.Duration
	}{
		{
			label: "allowed_attenuated_call",
			token: EncodeToken(attenuatedRaw),
			skill: "code-review",
			repo:  "org/app",
		},
		{
			label: "denied_escalated_skill_deploy_prod",
			token: EncodeToken(attenuatedRaw),
			skill: "deploy-prod",
			repo:  "org/app",
		},
		{
			label: "denied_wrong_repo_org_secrets",
			token: EncodeToken(attenuatedRaw),
			skill: "code-review",
			repo:  "org/secrets",
		},
		{
			label: "denied_tampered_biscuit_bytes",
			token: EncodeToken(tamperedRaw),
			skill: "code-review",
			repo:  "org/app",
		},
		{
			label:      "denied_expired_attenuation_ttl",
			token:      EncodeToken(attenuatedRaw),
			skill:      "code-review",
			repo:       "org/app",
			timeOffset: 6 * time.Minute,
		},
		{
			label: "denied_missing_token",
			token: "",
			skill: "code-review",
			repo:  "org/app",
		},
	}

	for _, tc := range cases {
		clockOffset.Store(int64(tc.timeOffset))
		client, err := a2aclient.NewFromCard(
			ctx,
			card,
			a2aclient.WithJSONRPCTransport(httpClient),
			a2aclient.WithCallInterceptors(&BearerClientInterceptor{Token: tc.token}),
		)
		if err != nil {
			return fmt.Errorf("create a2a client (%s): %w", tc.label, err)
		}
		msg := a2a.NewMessage(a2a.MessageRoleUser, a2a.NewTextPart("review PR #42"))
		msg.Metadata = map[string]any{
			"skill": tc.skill,
			"repo":  tc.repo,
		}
		resp, err := client.SendMessage(ctx, &a2a.SendMessageRequest{Message: msg})
		if err != nil {
			fmt.Fprintf(out, "case=%-35s status=DENIED reason=%s error=%q\n", tc.label, a2a.ErrorReason(err), err.Error())
			continue
		}
		replyText := ""
		if m, ok := resp.(*a2a.Message); ok && len(m.Parts) > 0 {
			replyText = m.Parts[0].Text()
		}
		fmt.Fprintf(out, "case=%-35s status=ALLOWED reply=%q\n", tc.label, replyText)
	}
	clockOffset.Store(0)

	// 3. Real a2a-go/v2 push.HTTPPushSender dial-time SSRF guard check.
	fmt.Fprintln(out, "\n=== 3. Live a2a-go/v2 Push Notification Webhook SSRF Guard ===")
	var trapHits atomic.Int32
	trapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen webhook trap: %w", err)
	}
	defer trapLn.Close()
	trapSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			trapHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() { _ = trapSrv.Serve(trapLn) }()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = trapSrv.Shutdown(shutdownCtx)
	}()

	ssrfTargets := []string{
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://" + trapLn.Addr().String() + "/internal-admin",
	}
	for _, res := range ProbeWebhookSSRF(ctx, ssrfTargets) {
		fmt.Fprintf(out, "webhook_target=%-65s blocked=%t err=%q\n", res.Target, res.Blocked, res.ErrText)
	}
	fmt.Fprintf(out, "local_loopback_trap_hits=%d\n", trapHits.Load())

	// 4. Verify TLS 1.3 NSS Key Log secrets captured with zero MITM.
	fmt.Fprintln(out, "\n=== 4. TLS 1.3 NSS Key Log Labels Captured (Zero MITM) ===")
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(keylogBuf.String()), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && !seen[fields[0]] {
			seen[fields[0]] = true
			fmt.Fprintf(out, "%s client_random_hex_len=%d secret_hex_len=%d\n", fields[0], len(fields[1]), len(fields[2]))
		}
	}
	return nil
}
