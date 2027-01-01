package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"iter"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
	"github.com/a2aproject/a2a-go/v2/a2acrypto"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/a2aproject/a2a-go/v2/a2asrv/push"
)

// GenerateLoopbackTLS creates an ephemeral ECDSA P-256 certificate valid for 127.0.0.1
// and returns matching TLS 1.3-only server and client configurations.
func GenerateLoopbackTLS(keylogWriter io.Writer) (*tls.Config, *tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate tls key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse certificate: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	serverTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        parsed,
		}},
	}
	clientTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		KeyLogWriter: keylogWriter,
	}
	return serverTLS, clientTLS, nil
}

// NewCardSignerPair creates an ECDSA P-256 JWS signer and matching verifier for A2A Agent Cards.
func NewCardSignerPair(kid string) (*a2acrypto.Signer, *a2acrypto.Verifier, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate card signing key: %w", err)
	}
	signer, err := a2acrypto.NewSigner(a2acrypto.SignerConfig{
		PrivateKey: key,
		KeyID:      kid,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create card signer: %w", err)
	}
	verifier := a2acrypto.NewVerifier(a2acrypto.VerifierConfig{
		KeyResolver: a2acrypto.KeyResolverFunc(func(_ context.Context, requestedKID string) (crypto.PublicKey, error) {
			if requestedKID != kid {
				return nil, fmt.Errorf("unknown key id %q", requestedKID)
			}
			return key.Public(), nil
		}),
	})
	return signer, verifier, nil
}

// BiscuitAuthInterceptor enforces Ed25519 signature verification and Biscuit Datalog
// attenuation inside the official a2asrv request pipeline before the executor runs.
// Production executors must enforce the verified callCtx.User.Attributes at tool
// execution time rather than trusting untrusted prompt text inside Message.Parts.
type BiscuitAuthInterceptor struct {
	a2asrv.PassthroughCallInterceptor
	RootPub    ed25519.PublicKey
	Audience   string
	RevokedIDs map[string]bool
	Now        func() time.Time
}

// Before validates the Bearer Biscuit token against the requested skill and repo metadata.
func (b *BiscuitAuthInterceptor) Before(ctx context.Context, callCtx *a2asrv.CallContext, req *a2asrv.Request) (context.Context, any, error) {
	authHeaders, ok := callCtx.ServiceParams().Get("authorization")
	if !ok || len(authHeaders) == 0 {
		return ctx, nil, a2a.NewError(a2a.ErrUnauthenticated, "missing Authorization Bearer biscuit token")
	}
	encoded, found := strings.CutPrefix(authHeaders[0], "Bearer ")
	if !found || encoded == "" {
		return ctx, nil, a2a.NewError(a2a.ErrUnauthenticated, "Authorization header must use Bearer scheme")
	}

	rawToken, err := DecodeToken(encoded)
	if err != nil {
		return ctx, nil, a2a.NewError(a2a.ErrUnauthenticated, err.Error())
	}

	skill, repo := extractRequestScope(req.Payload)
	now := time.Now().UTC()
	if b.Now != nil {
		now = b.Now().UTC()
	}

	agentID, err := VerifyAndAuthorizeWithOptions(rawToken, b.RootPub, VerifyOptions{
		Audience:   b.Audience,
		Skill:      skill,
		Repo:       repo,
		Now:        now,
		RevokedIDs: b.RevokedIDs,
	})
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return ctx, nil, a2a.NewError(a2a.ErrUnauthenticated, err.Error())
		}
		return ctx, nil, a2a.NewError(a2a.ErrUnauthorized, fmt.Sprintf("denied skill=%q repo=%q: %v", skill, repo, err))
	}

	callCtx.User = a2asrv.NewAuthenticatedUser(agentID, map[string]any{
		"skill": skill,
		"repo":  repo,
	})
	return ctx, nil, nil
}

func extractRequestScope(payload any) (skill, repo string) {
	sendReq, ok := payload.(*a2a.SendMessageRequest)
	if !ok || sendReq == nil || sendReq.Message == nil {
		return "", ""
	}
	if v, ok := sendReq.Message.Metadata["skill"].(string); ok {
		skill = v
	}
	if v, ok := sendReq.Message.Metadata["repo"].(string); ok {
		repo = v
	}
	return skill, repo
}

// BearerClientInterceptor attaches a Bearer token to outgoing A2A client calls.
type BearerClientInterceptor struct {
	a2aclient.PassthroughInterceptor
	Token string
}

// Before injects the Authorization header into ServiceParams for JSON-RPC/HTTP transport.
func (i *BearerClientInterceptor) Before(ctx context.Context, req *a2aclient.Request) (context.Context, any, error) {
	if i.Token != "" {
		if req.ServiceParams == nil {
			req.ServiceParams = a2aclient.ServiceParams{}
		}
		req.ServiceParams.Append("Authorization", "Bearer "+i.Token)
	}
	return ctx, nil, nil
}

// BuildAgentCard constructs the peer agent's A2A AgentCard declaring JSON-RPC transport,
// skills, and Bearer Biscuit security requirements.
func BuildAgentCard(invokeURL string) *a2a.AgentCard {
	return &a2a.AgentCard{
		Name:        "Code Review Worker Agent",
		Description: "A2A v1.0 worker protected by offline-attenuated Eclipse Biscuit tokens.",
		Version:     "1.0.0",
		SupportedInterfaces: []*a2a.AgentInterface{
			a2a.NewAgentInterface(invokeURL, a2a.TransportProtocolJSONRPC),
		},
		DefaultInputModes:  []string{"text/plain"},
		DefaultOutputModes: []string{"text/plain"},
		Capabilities: a2a.AgentCapabilities{
			Streaming:         true,
			PushNotifications: true,
		},
		SecuritySchemes: a2a.NamedSecuritySchemes{
			"biscuit": a2a.HTTPAuthSecurityScheme{
				Scheme:       "Bearer",
				BearerFormat: "Biscuit",
				Description:  "Ed25519-signed capability token with offline Datalog attenuation",
			},
		},
		SecurityRequirements: a2a.SecurityRequirementsOptions{
			{"biscuit": {}},
		},
		Skills: []a2a.AgentSkill{
			{
				ID:          "code-review",
				Name:        "Pull Request Review",
				Description: "Read-only code review on an authorized repository",
				Tags:        []string{"review", "read-only"},
			},
			{
				ID:          "deploy-prod",
				Name:        "Production Deploy",
				Description: "Privileged deployment operation",
				Tags:        []string{"deploy", "privileged"},
			},
		},
	}
}

// NewA2AHandler builds an HTTP mux serving the JWS-signed AgentCard at
// /.well-known/agent-card.json and the Biscuit-guarded JSON-RPC 2.0 endpoint at /a2a.
func NewA2AHandler(invokeURL string, rootPub ed25519.PublicKey, cardSigner *a2acrypto.Signer, nowFn func() time.Time) http.Handler {
	baseCard := BuildAgentCard(invokeURL)
	signedProducer := a2asrv.NewSignedCardProducer(
		a2asrv.AgentCardProducerFn(func(context.Context) (*a2a.AgentCard, error) {
			return baseCard, nil
		}),
		a2asrv.SignerResolverFunc(func(context.Context) ([]*a2acrypto.Signer, error) {
			return []*a2acrypto.Signer{cardSigner}, nil
		}),
	)

	executor := a2asrv.AgentExecutorFunc(func(ctx context.Context, ec *a2asrv.ExecutorContext) iter.Seq2[a2a.Event, error] {
		return func(yield func(a2a.Event, error) bool) {
			caller := "unknown"
			skill, repo := "", ""
			if callCtx, ok := a2asrv.CallContextFrom(ctx); ok && callCtx.User != nil {
				caller = callCtx.User.Name
				if s, ok := callCtx.User.Attributes["skill"].(string); ok {
					skill = s
				}
				if r, ok := callCtx.User.Attributes["repo"].(string); ok {
					repo = r
				}
			}
			reply := fmt.Sprintf("executed skill=%s repo=%s for verified caller=%s", skill, repo, caller)
			yield(a2a.NewMessage(a2a.MessageRoleAgent, a2a.NewTextPart(reply)), nil)
		}
	})

	reqHandler := a2asrv.NewHandler(
		executor,
		a2asrv.WithCallInterceptors(&BiscuitAuthInterceptor{
			RootPub: rootPub,
			Now:     nowFn,
		}),
	)

	mux := http.NewServeMux()
	mux.Handle(a2asrv.WellKnownAgentCardPath, a2asrv.NewAgentCardHandler(signedProducer))
	mux.Handle("/a2a", a2asrv.NewJSONRPCHandler(reqHandler))
	return mux
}

// WebhookProbeResult captures a live delivery attempt through a2a-go/v2's built-in
// push.HTTPPushSender SSRF guard.
type WebhookProbeResult struct {
	Target  string
	Blocked bool
	ErrText string
}

// ProbeWebhookSSRF invokes the official a2a-go/v2 push.HTTPPushSender against each target URL
// with AllowPrivateNetworks=false (the default) to verify dial-time post-DNS SSRF blocking.
func ProbeWebhookSSRF(ctx context.Context, targets []string) []WebhookProbeResult {
	sender := push.NewHTTPPushSender(&push.HTTPSenderConfig{
		Timeout:     2 * time.Second,
		FailOnError: true,
	})
	event := a2a.NewMessage(a2a.MessageRoleAgent, a2a.NewTextPart("webhook-ssrf-check"))

	results := make([]WebhookProbeResult, 0, len(targets))
	for _, target := range targets {
		err := sender.SendPush(ctx, &a2a.PushConfig{
			URL:   target,
			Token: "canary-push-token",
		}, event)
		res := WebhookProbeResult{Target: target}
		if err != nil {
			res.Blocked = true
			res.ErrText = err.Error()
		}
		results = append(results, res)
	}
	return results
}
