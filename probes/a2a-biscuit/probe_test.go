package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
	"github.com/a2aproject/a2a-go/v2/a2aclient/agentcard"
)

func TestMintAttenuateAndVerifyBiscuit(t *testing.T) {
	t.Parallel()

	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(other) error = %v", err)
	}

	baseTime := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	rootRaw, err := MintRootToken(rootPriv, "orchestrator-a", []string{"code-review", "deploy-prod"}, baseTime.Add(time.Hour))
	if err != nil {
		t.Fatalf("MintRootToken() error = %v", err)
	}
	attenuatedRaw, err := AttenuateOffline(rootRaw, "code-review", "org/app", baseTime.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("AttenuateOffline() error = %v", err)
	}
	if len(attenuatedRaw) <= len(rootRaw) {
		t.Fatalf("expected attenuated token (%d bytes) to be larger than root (%d bytes)", len(attenuatedRaw), len(rootRaw))
	}

	tests := []struct {
		name      string
		token     []byte
		pub       ed25519.PublicKey
		skill     string
		repo      string
		now       time.Time
		wantAgent string
		wantErr   error
	}{
		{
			name:      "root_allows_deploy_prod",
			token:     rootRaw,
			pub:       rootPub,
			skill:     "deploy-prod",
			repo:      "org/any",
			now:       baseTime.Add(time.Minute),
			wantAgent: "orchestrator-a",
		},
		{
			name:      "attenuated_allows_code_review_on_org_app",
			token:     attenuatedRaw,
			pub:       rootPub,
			skill:     "code-review",
			repo:      "org/app",
			now:       baseTime.Add(2 * time.Minute),
			wantAgent: "orchestrator-a",
		},
		{
			name:    "attenuated_blocks_escalated_skill",
			token:   attenuatedRaw,
			pub:     rootPub,
			skill:   "deploy-prod",
			repo:    "org/app",
			now:     baseTime.Add(2 * time.Minute),
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "attenuated_blocks_other_repo",
			token:   attenuatedRaw,
			pub:     rootPub,
			skill:   "code-review",
			repo:    "org/secrets",
			now:     baseTime.Add(2 * time.Minute),
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "attenuated_blocks_expired_time",
			token:   attenuatedRaw,
			pub:     rootPub,
			skill:   "code-review",
			repo:    "org/app",
			now:     baseTime.Add(10 * time.Minute),
			wantErr: ErrPolicyDenied,
		},
		{
			name:    "tampered_token_rejected_cryptographically",
			token:   TamperToken(attenuatedRaw),
			pub:     rootPub,
			skill:   "code-review",
			repo:    "org/app",
			now:     baseTime.Add(time.Minute),
			wantErr: ErrInvalidToken,
		},
		{
			name:    "wrong_root_public_key_rejected",
			token:   attenuatedRaw,
			pub:     otherPub,
			skill:   "code-review",
			repo:    "org/app",
			now:     baseTime.Add(time.Minute),
			wantErr: ErrInvalidToken,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent, err := VerifyAndAuthorize(tc.token, tc.pub, tc.skill, tc.repo, tc.now)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyAndAuthorize() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyAndAuthorize() unexpected error = %v", err)
			}
			if agent != tc.wantAgent {
				t.Fatalf("VerifyAndAuthorize() agent = %q, want %q", agent, tc.wantAgent)
			}
		})
	}
}

func TestMintRootTokenValidation(t *testing.T) {
	t.Parallel()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}

	tests := []struct {
		name    string
		priv    ed25519.PrivateKey
		agentID string
		wantErr bool
	}{
		{name: "short_key", priv: ed25519.PrivateKey{1, 2, 3}, agentID: "a", wantErr: true},
		{name: "empty_agent", priv: priv, agentID: "", wantErr: true},
		{name: "valid", priv: priv, agentID: "agent-1", wantErr: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := MintRootToken(tc.priv, tc.agentID, []string{"code-review"}, time.Now().Add(time.Minute))
			if (err != nil) != tc.wantErr {
				t.Fatalf("MintRootToken() err = %v, wantErr = %t", err, tc.wantErr)
			}
		})
	}
}

func TestEncodeDecodeAndTamperToken(t *testing.T) {
	t.Parallel()

	orig := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	encoded := EncodeToken(orig)
	decoded, err := DecodeToken(encoded)
	if err != nil {
		t.Fatalf("DecodeToken() error = %v", err)
	}
	if !bytes.Equal(decoded, orig) {
		t.Fatalf("DecodeToken() = %x, want %x", decoded, orig)
	}
	if _, err := DecodeToken("%%%invalid%%%"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("DecodeToken(invalid) error = %v, want ErrInvalidToken", err)
	}
	tampered := TamperToken(orig)
	if bytes.Equal(tampered, orig) {
		t.Fatal("TamperToken() did not modify bytes")
	}
}

func TestGenerateLoopbackTLSAndKeylog(t *testing.T) {
	t.Parallel()

	var keylog bytes.Buffer
	serverTLS, clientTLS, err := GenerateLoopbackTLS(&keylog)
	if err != nil {
		t.Fatalf("GenerateLoopbackTLS() error = %v", err)
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts.TLS = serverTLS
	ts.StartTLS()
	defer ts.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}}
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("GET TLS server error = %v", err)
	}
	resp.Body.Close()

	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection, got %+v", resp.TLS)
	}
	if !strings.Contains(keylog.String(), "CLIENT_TRAFFIC_SECRET_0") {
		t.Fatalf("expected CLIENT_TRAFFIC_SECRET_0 in keylog, got %q", keylog.String())
	}
}

func TestA2AServerEndToEndWithBiscuitAndSignedCard(t *testing.T) {
	t.Parallel()

	var keylog bytes.Buffer
	serverTLS, clientTLS, err := GenerateLoopbackTLS(&keylog)
	if err != nil {
		t.Fatalf("GenerateLoopbackTLS() error = %v", err)
	}
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	cardSigner, cardVerifier, err := NewCardSignerPair("test-kid-1")
	if err != nil {
		t.Fatalf("NewCardSignerPair() error = %v", err)
	}

	fixedNow := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatalf("tls.Listen() error = %v", err)
	}
	defer ln.Close()

	baseURL := "https://" + ln.Addr().String()
	srv := &http.Server{
		Handler:           NewA2AHandler(baseURL+"/a2a", rootPub, cardSigner, func() time.Time { return fixedNow }),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}}
	resolver := &agentcard.Resolver{Client: httpClient, Verifier: cardVerifier}
	card, err := resolver.Resolve(context.Background(), baseURL)
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if len(card.Signatures) != 1 {
		t.Fatalf("expected 1 JWS signature on card, got %d", len(card.Signatures))
	}

	// Wrong verifier must reject the JWS-signed card.
	_, wrongVerifier, err := NewCardSignerPair("wrong-kid")
	if err != nil {
		t.Fatalf("NewCardSignerPair(wrong) error = %v", err)
	}
	wrongResolver := &agentcard.Resolver{Client: httpClient, Verifier: wrongVerifier}
	if _, err := wrongResolver.Resolve(context.Background(), baseURL); err == nil {
		t.Fatal("expected Resolve() with wrong verifier to fail")
	}

	rootRaw, err := MintRootToken(rootPriv, "orch-1", []string{"code-review", "deploy-prod"}, fixedNow.Add(time.Hour))
	if err != nil {
		t.Fatalf("MintRootToken() error = %v", err)
	}
	attenuatedRaw, err := AttenuateOffline(rootRaw, "code-review", "org/app", fixedNow.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("AttenuateOffline() error = %v", err)
	}

	tests := []struct {
		name       string
		token      string
		skill      string
		repo       string
		wantErr    error
		wantSubstr string
	}{
		{
			name:       "allowed",
			token:      EncodeToken(attenuatedRaw),
			skill:      "code-review",
			repo:       "org/app",
			wantSubstr: "executed skill=code-review repo=org/app for verified caller=orch-1",
		},
		{
			name:    "escalated_skill_denied",
			token:   EncodeToken(attenuatedRaw),
			skill:   "deploy-prod",
			repo:    "org/app",
			wantErr: a2a.ErrUnauthorized,
		},
		{
			name:    "tampered_unauthenticated",
			token:   EncodeToken(TamperToken(attenuatedRaw)),
			skill:   "code-review",
			repo:    "org/app",
			wantErr: a2a.ErrUnauthenticated,
		},
		{
			name:    "missing_token_unauthenticated",
			token:   "",
			skill:   "code-review",
			repo:    "org/app",
			wantErr: a2a.ErrUnauthenticated,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, err := a2aclient.NewFromCard(
				context.Background(),
				card,
				a2aclient.WithJSONRPCTransport(httpClient),
				a2aclient.WithCallInterceptors(&BearerClientInterceptor{Token: tc.token}),
			)
			if err != nil {
				t.Fatalf("NewFromCard() error = %v", err)
			}
			msg := a2a.NewMessage(a2a.MessageRoleUser, a2a.NewTextPart("check"))
			msg.Metadata = map[string]any{"skill": tc.skill, "repo": tc.repo}
			resp, err := client.SendMessage(context.Background(), &a2a.SendMessageRequest{Message: msg})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SendMessage() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SendMessage() unexpected error = %v", err)
			}
			m, ok := resp.(*a2a.Message)
			if !ok || len(m.Parts) == 0 || !strings.Contains(m.Parts[0].Text(), tc.wantSubstr) {
				t.Fatalf("unexpected A2A reply: %+v", resp)
			}
		})
	}
}

func TestProbeWebhookSSRFBlocksLoopbackAndIMDS(t *testing.T) {
	t.Parallel()

	var trapHits atomic.Int32
	trapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	defer trapLn.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			trapHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
		ReadHeaderTimeout: time.Second,
	}
	go func() { _ = srv.Serve(trapLn) }()
	defer srv.Close()

	targets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://" + trapLn.Addr().String() + "/webhook",
	}
	results := ProbeWebhookSSRF(context.Background(), targets)
	if len(results) != len(targets) {
		t.Fatalf("got %d results, want %d", len(results), len(targets))
	}
	for _, r := range results {
		if !r.Blocked {
			t.Errorf("expected SSRF target %s to be blocked", r.Target)
		}
		if !strings.Contains(r.ErrText, "blocked address range") {
			t.Errorf("expected blocked address range error for %s, got %q", r.Target, r.ErrText)
		}
	}
	if trapHits.Load() != 0 {
		t.Fatalf("loopback webhook trap received %d hits, want 0", trapHits.Load())
	}
}

func TestAttenuateOfflineErrorCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		parentRaw []byte
		wantErr   bool
	}{
		{name: "empty_parent", parentRaw: nil, wantErr: true},
		{name: "corrupt_parent", parentRaw: []byte("not-a-biscuit"), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := AttenuateOffline(tc.parentRaw, "code-review", "org/app", time.Now().Add(time.Minute))
			if (err != nil) != tc.wantErr {
				t.Fatalf("AttenuateOffline() err = %v, wantErr = %t", err, tc.wantErr)
			}
		})
	}
}

func TestNewCardSignerPair(t *testing.T) {
	t.Parallel()

	signer, verifier, err := NewCardSignerPair("kid-1")
	if err != nil {
		t.Fatalf("NewCardSignerPair() error = %v", err)
	}
	payload := []byte(`{"name":"agent","version":"1.0.0"}`)
	sig, err := signer.Sign(context.Background(), payload)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}

	tests := []struct {
		name    string
		payload []byte
		wantErr bool
	}{
		{name: "valid_payload", payload: payload, wantErr: false},
		{name: "tampered_payload", payload: []byte(`{"name":"evil","version":"1.0.0"}`), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := verifier.Verify(context.Background(), tc.payload, sig)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Verify() err = %v, wantErr = %t", err, tc.wantErr)
			}
		})
	}
}

func TestExtractRequestScope(t *testing.T) {
	t.Parallel()

	msgWithMeta := a2a.NewMessage(a2a.MessageRoleUser, a2a.NewTextPart("hi"))
	msgWithMeta.Metadata = map[string]any{"skill": "code-review", "repo": "org/app"}

	tests := []struct {
		name      string
		payload   any
		wantSkill string
		wantRepo  string
	}{
		{name: "nil_payload", payload: nil},
		{name: "other_type", payload: "not-a-send-request"},
		{name: "nil_message", payload: &a2a.SendMessageRequest{}},
		{name: "empty_metadata", payload: &a2a.SendMessageRequest{Message: a2a.NewMessage(a2a.MessageRoleUser)}},
		{name: "populated_metadata", payload: &a2a.SendMessageRequest{Message: msgWithMeta}, wantSkill: "code-review", wantRepo: "org/app"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotSkill, gotRepo := extractRequestScope(tc.payload)
			if gotSkill != tc.wantSkill || gotRepo != tc.wantRepo {
				t.Fatalf("extractRequestScope() = (%q, %q), want (%q, %q)", gotSkill, gotRepo, tc.wantSkill, tc.wantRepo)
			}
		})
	}
}

func TestBearerClientInterceptor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		token    string
		init     a2aclient.ServiceParams
		wantAuth []string
	}{
		{name: "empty_token_noop", token: "", wantAuth: nil},
		{name: "nil_params_sets_header", token: "tok1", wantAuth: []string{"Bearer tok1"}},
		{name: "existing_params_preserved", token: "tok2", init: a2aclient.ServiceParams{"x-test": {"1"}}, wantAuth: []string{"Bearer tok2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ic := &BearerClientInterceptor{Token: tc.token}
			req := &a2aclient.Request{ServiceParams: tc.init}
			if _, _, err := ic.Before(context.Background(), req); err != nil {
				t.Fatalf("Before() error = %v", err)
			}
			got := req.ServiceParams.Get("authorization")
			if len(got) != len(tc.wantAuth) || (len(got) == 1 && got[0] != tc.wantAuth[0]) {
				t.Fatalf("Authorization = %v, want %v", got, tc.wantAuth)
			}
		})
	}
}

func TestRunLiveProbe(t *testing.T) {
	t.Parallel()

	keylogFile := filepath.Join(t.TempDir(), "a2a.keys")
	var out bytes.Buffer
	if err := run(context.Background(), keylogFile, &out); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	text := out.String()
	for _, want := range []string{
		`"jwsVerified": true`,
		`case=allowed_attenuated_call`,
		`status=ALLOWED`,
		`case=denied_escalated_skill_deploy_prod`,
		`reason=UNAUTHORIZED`,
		`case=denied_tampered_biscuit_bytes`,
		`reason=UNAUTHENTICATED`,
		`local_loopback_trap_hits=0`,
		`CLIENT_TRAFFIC_SECRET_0`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("run() output missing %q", want)
		}
	}
	rawKeys, err := os.ReadFile(keylogFile)
	if err != nil {
		t.Fatalf("ReadFile(%s) error = %v", keylogFile, err)
	}
	if !strings.Contains(string(rawKeys), "CLIENT_TRAFFIC_SECRET_0") {
		t.Fatalf("keylog file missing CLIENT_TRAFFIC_SECRET_0")
	}
}

func TestRevocationIDs(t *testing.T) {
	t.Parallel()

	_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	baseTime := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	rootRaw, err := MintRootToken(rootPriv, "orch", []string{"code-review"}, baseTime.Add(time.Hour))
	if err != nil {
		t.Fatalf("MintRootToken() error = %v", err)
	}
	attRaw, err := AttenuateOfflineWithAudience(rootRaw, "spiffe://corp/worker-a", "code-review", "org/app", baseTime.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("AttenuateOfflineWithAudience() error = %v", err)
	}

	tests := []struct {
		name    string
		raw     []byte
		wantLen int
		wantErr error
	}{
		{name: "root_has_one_block_id", raw: rootRaw, wantLen: 1},
		{name: "attenuated_has_two_block_ids", raw: attRaw, wantLen: 2},
		{name: "invalid_bytes", raw: []byte("bad"), wantErr: ErrInvalidToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ids, err := RevocationIDs(tc.raw)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("RevocationIDs() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("RevocationIDs() unexpected error = %v", err)
			}
			if len(ids) != tc.wantLen {
				t.Fatalf("len(RevocationIDs()) = %d, want %d", len(ids), tc.wantLen)
			}
			for i, id := range ids {
				if id == "" {
					t.Errorf("revocation id[%d] is empty", i)
				}
			}
		})
	}
}

func TestAttenuateOfflineWithAudienceAndRevocation(t *testing.T) {
	t.Parallel()

	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	baseTime := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	rootRaw, err := MintRootToken(rootPriv, "orch-a", []string{"code-review"}, baseTime.Add(time.Hour))
	if err != nil {
		t.Fatalf("MintRootToken() error = %v", err)
	}
	attRaw, err := AttenuateOfflineWithAudience(rootRaw, "spiffe://corp/worker-a", "code-review", "org/app", baseTime.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("AttenuateOfflineWithAudience() error = %v", err)
	}
	ids, err := RevocationIDs(attRaw)
	if err != nil || len(ids) != 2 {
		t.Fatalf("RevocationIDs() = (%v, %v), want 2 IDs", ids, err)
	}

	tests := []struct {
		name    string
		opts    VerifyOptions
		wantErr error
	}{
		{
			name: "matching_audience_allowed",
			opts: VerifyOptions{
				Audience: "spiffe://corp/worker-a",
				Skill:    "code-review",
				Repo:     "org/app",
				Now:      baseTime.Add(time.Minute),
			},
		},
		{
			name: "cross_service_audience_replay_denied",
			opts: VerifyOptions{
				Audience: "spiffe://corp/worker-b",
				Skill:    "code-review",
				Repo:     "org/app",
				Now:      baseTime.Add(time.Minute),
			},
			wantErr: ErrPolicyDenied,
		},
		{
			name: "revoked_block1_delegation_denied",
			opts: VerifyOptions{
				Audience:   "spiffe://corp/worker-a",
				Skill:      "code-review",
				Repo:       "org/app",
				Now:        baseTime.Add(time.Minute),
				RevokedIDs: map[string]bool{ids[1]: true},
			},
			wantErr: ErrTokenRevoked,
		},
		{
			name: "revoked_block0_root_kills_delegation_tree",
			opts: VerifyOptions{
				Audience:   "spiffe://corp/worker-a",
				Skill:      "code-review",
				Repo:       "org/app",
				Now:        baseTime.Add(time.Minute),
				RevokedIDs: map[string]bool{ids[0]: true},
			},
			wantErr: ErrTokenRevoked,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := VerifyAndAuthorizeWithOptions(attRaw, rootPub, tc.opts)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("VerifyAndAuthorizeWithOptions() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyAndAuthorizeWithOptions() unexpected error = %v", err)
			}
			if got != "orch-a" {
				t.Fatalf("caller = %q, want %q", got, "orch-a")
			}
		})
	}
}
