package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

var (
	// ErrInvalidToken indicates malformed encoding or failed Ed25519 verification.
	ErrInvalidToken = errors.New("invalid or tampered biscuit token")
	// ErrPolicyDenied indicates a cryptographically valid token failed Datalog authorization.
	ErrPolicyDenied = errors.New("biscuit authorization denied")
	// ErrTokenRevoked indicates one of the token's block revocation IDs is on the denylist.
	ErrTokenRevoked = errors.New("biscuit token revoked")
)

// VerifyOptions specifies the ambient request facts and optional revocation list
// checked when verifying a Biscuit token.
type VerifyOptions struct {
	Audience   string
	Skill      string
	Repo       string
	Now        time.Time
	RevokedIDs map[string]bool
}

// MintRootToken creates a signed Block 0 authority Biscuit for an orchestrator agent.
func MintRootToken(rootPriv ed25519.PrivateKey, agentID string, allowedSkills []string, exp time.Time) ([]byte, error) {
	if len(rootPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key size: %d", len(rootPriv))
	}
	if agentID == "" {
		return nil, errors.New("agentID must not be empty")
	}

	builder := biscuit.NewBuilder(rootPriv)

	block, err := parser.FromStringBlockWithParams(`
		agent({agent});
		check if time($t), $t <= {exp};
	`, map[string]biscuit.Term{
		"agent": biscuit.String(agentID),
		"exp":   biscuit.Date(exp.UTC()),
	})
	if err != nil {
		return nil, fmt.Errorf("parse authority block: %w", err)
	}
	if err := builder.AddBlock(block); err != nil {
		return nil, fmt.Errorf("add authority block: %w", err)
	}

	for _, skill := range allowedSkills {
		skillBlock, err := parser.FromStringBlockWithParams(`
			allow_skill({skill});
		`, map[string]biscuit.Term{
			"skill": biscuit.String(skill),
		})
		if err != nil {
			return nil, fmt.Errorf("parse skill %q: %w", skill, err)
		}
		if err := builder.AddBlock(skillBlock); err != nil {
			return nil, fmt.Errorf("add skill %q: %w", skill, err)
		}
	}

	tok, err := builder.Build()
	if err != nil {
		return nil, fmt.Errorf("build root biscuit: %w", err)
	}
	raw, err := tok.Serialize()
	if err != nil {
		return nil, fmt.Errorf("serialize root biscuit: %w", err)
	}
	return raw, nil
}

// AttenuateOffline narrows an existing Biscuit in memory with zero network round trips
// and without access to the root signing key.
func AttenuateOffline(parentRaw []byte, skill, repo string, exp time.Time) ([]byte, error) {
	return AttenuateOfflineWithAudience(parentRaw, "", skill, repo, exp)
}

// AttenuateOfflineWithAudience narrows an existing Biscuit offline and optionally pins
// a target service audience (aud) so the delegated token cannot be replayed at another service.
func AttenuateOfflineWithAudience(parentRaw []byte, aud, skill, repo string, exp time.Time) ([]byte, error) {
	parent, err := biscuit.Unmarshal(parentRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal parent biscuit: %w", err)
	}

	blockBuilder := parent.CreateBlock()
	src := `
		check if skill({skill});
		check if repo({repo});
		check if time($t), $t <= {exp};
	`
	params := map[string]biscuit.Term{
		"skill": biscuit.String(skill),
		"repo":  biscuit.String(repo),
		"exp":   biscuit.Date(exp.UTC()),
	}
	if aud != "" {
		src += "\n\t\tcheck if aud({aud});\n"
		params["aud"] = biscuit.String(aud)
	}
	attenuation, err := parser.FromStringBlockWithParams(src, params)
	if err != nil {
		return nil, fmt.Errorf("parse attenuation block: %w", err)
	}
	if err := blockBuilder.AddBlock(attenuation); err != nil {
		return nil, fmt.Errorf("add attenuation block: %w", err)
	}

	attenuated, err := parent.Append(rand.Reader, blockBuilder.Build())
	if err != nil {
		return nil, fmt.Errorf("append attenuation block: %w", err)
	}
	raw, err := attenuated.Serialize()
	if err != nil {
		return nil, fmt.Errorf("serialize attenuated biscuit: %w", err)
	}
	return raw, nil
}

// RevocationIDs returns the lowercase hex revocation identifier of every block in the Biscuit
// (index 0 is the root authority block; index >= 1 are appended attenuation blocks).
func RevocationIDs(rawToken []byte) ([]string, error) {
	tok, err := biscuit.Unmarshal(rawToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	rawIDs := tok.RevocationIds()
	out := make([]string, len(rawIDs))
	for i, id := range rawIDs {
		out[i] = hex.EncodeToString(id)
	}
	return out, nil
}

// VerifyAndAuthorize checks the Ed25519 signature chain against rootPub and evaluates
// the Biscuit Datalog policy against the requested A2A skill, repo, and current time.
func VerifyAndAuthorize(rawToken []byte, rootPub ed25519.PublicKey, skill, repo string, now time.Time) (string, error) {
	return VerifyAndAuthorizeWithOptions(rawToken, rootPub, VerifyOptions{
		Skill: skill,
		Repo:  repo,
		Now:   now,
	})
}

// VerifyAndAuthorizeWithOptions checks the Ed25519 signature chain, rejects tokens matching any
// revoked block ID (root or delegated), and evaluates Datalog policy including optional aud pinning.
func VerifyAndAuthorizeWithOptions(rawToken []byte, rootPub ed25519.PublicKey, opts VerifyOptions) (string, error) {
	tok, err := biscuit.Unmarshal(rawToken)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	authz, err := tok.Authorizer(rootPub)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	if len(opts.RevokedIDs) > 0 {
		for _, id := range tok.RevocationIds() {
			hexID := hex.EncodeToString(id)
			if opts.RevokedIDs[hexID] {
				return "", fmt.Errorf("%w: revocation_id=%s", ErrTokenRevoked, hexID)
			}
		}
	}

	policySrc := `
		skill({skill});
		repo({repo});
		time({now});
		allow if agent($a), allow_skill({skill});
	`
	params := map[string]biscuit.Term{
		"skill": biscuit.String(opts.Skill),
		"repo":  biscuit.String(opts.Repo),
		"now":   biscuit.Date(opts.Now.UTC()),
	}
	if opts.Audience != "" {
		policySrc = "aud({aud});\n" + policySrc
		params["aud"] = biscuit.String(opts.Audience)
	}
	policy, err := parser.FromStringAuthorizerWithParams(policySrc, params)
	if err != nil {
		return "", fmt.Errorf("parse authorizer policy: %w", err)
	}
	authz.AddAuthorizer(policy)

	if err := authz.Authorize(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrPolicyDenied, err)
	}

	rule, err := parser.FromStringRule(`caller($a) <- agent($a)`)
	if err != nil {
		return "", fmt.Errorf("parse caller query: %w", err)
	}
	facts, err := authz.Query(rule)
	if err != nil {
		return "", fmt.Errorf("query caller: %w", err)
	}
	for _, f := range facts {
		if len(f.IDs) == 1 {
			if s, ok := f.IDs[0].(biscuit.String); ok {
				return string(s), nil
			}
		}
	}
	return "", fmt.Errorf("%w: missing agent fact", ErrPolicyDenied)
}

// EncodeToken encodes raw Biscuit protobuf bytes as unpadded base64url for HTTP Bearer headers.
func EncodeToken(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeToken decodes a base64url-encoded Biscuit Bearer token.
func DecodeToken(encoded string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: base64url decode: %v", ErrInvalidToken, err)
	}
	return raw, nil
}

// TamperToken flips a byte inside a serialized Biscuit to simulate an adversarial token edit.
func TamperToken(raw []byte) []byte {
	cp := make([]byte, len(raw))
	copy(cp, raw)
	if len(cp) > 0 {
		cp[len(cp)/2] ^= 0xff
	}
	return cp
}
