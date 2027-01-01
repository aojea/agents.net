package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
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
)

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
	parent, err := biscuit.Unmarshal(parentRaw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal parent biscuit: %w", err)
	}

	blockBuilder := parent.CreateBlock()
	attenuation, err := parser.FromStringBlockWithParams(`
		check if skill({skill});
		check if repo({repo});
		check if time($t), $t <= {exp};
	`, map[string]biscuit.Term{
		"skill": biscuit.String(skill),
		"repo":  biscuit.String(repo),
		"exp":   biscuit.Date(exp.UTC()),
	})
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

// VerifyAndAuthorize checks the Ed25519 signature chain against rootPub and evaluates
// the Biscuit Datalog policy against the requested A2A skill, repo, and current time.
func VerifyAndAuthorize(rawToken []byte, rootPub ed25519.PublicKey, skill, repo string, now time.Time) (string, error) {
	tok, err := biscuit.Unmarshal(rawToken)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	authz, err := tok.Authorizer(rootPub)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	policy, err := parser.FromStringAuthorizerWithParams(`
		skill({skill});
		repo({repo});
		time({now});
		allow if agent($a), allow_skill({skill});
	`, map[string]biscuit.Term{
		"skill": biscuit.String(skill),
		"repo":  biscuit.String(repo),
		"now":   biscuit.Date(now.UTC()),
	})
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
