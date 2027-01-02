package guard

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const (
	signedExceptionVersion = 1
	maxSignedExceptionSize = 64 * 1024

	// ExceptionRevoked marks a managed exception that has been explicitly revoked prior to expiry.
	ExceptionRevoked = "revoked"
)

// SignedSecurityException wraps a SecurityException with a canonical digest, optional detached
// Ed25519 approval signature, and explicit revocation metadata.
type SignedSecurityException struct {
	Version       int                `json:"version"`
	Exception     *SecurityException `json:"exception"`
	Digest        string             `json:"digest"`
	SignerKey     string             `json:"signerKey,omitempty"`
	Signature     string             `json:"signature,omitempty"`
	Revoked       bool               `json:"revoked,omitempty"`
	RevokedAt     *time.Time         `json:"revokedAt,omitempty"`
	RevokedReason string             `json:"revokedReason,omitempty"`
}

// NewSignedSecurityException validates ex and seals its canonical digest.
func NewSignedSecurityException(ex *SecurityException) (*SignedSecurityException, error) {
	d, err := ex.Digest()
	if err != nil {
		return nil, err
	}
	return &SignedSecurityException{
		Version:   signedExceptionVersion,
		Exception: ex,
		Digest:    d,
	}, nil
}

// Verify validates wrapper version, embedded exception schema, and canonical Digest.
func (s *SignedSecurityException) Verify() error {
	if s == nil || s.Version != signedExceptionVersion || s.Exception == nil {
		return errors.New("signed security exception is missing required version or exception")
	}
	want, err := s.Exception.Digest()
	if err != nil {
		return err
	}
	if s.Digest != want {
		return errors.New("signed security exception digest does not match its contents")
	}
	if s.Revoked {
		if s.RevokedAt == nil || s.RevokedAt.IsZero() {
			return errors.New("revoked exception requires revokedAt timestamp")
		}
		if _, err := cleanApprovalText("revokedReason", s.RevokedReason, true); err != nil {
			return err
		}
	}
	return nil
}

// Sign attaches a detached Ed25519 signature over the exception's canonical Digest.
func (s *SignedSecurityException) Sign(priv ed25519.PrivateKey) error {
	if err := s.Verify(); err != nil {
		return err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("exception signing requires a valid Ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	s.SignerKey = base64.StdEncoding.EncodeToString(pub)
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(s.Digest)))
	return nil
}

// VerifySignature checks the embedded digest and verifies the detached Ed25519 signature against trusted.
func (s *SignedSecurityException) VerifySignature(trusted []ed25519.PublicKey) error {
	if err := s.Verify(); err != nil {
		return err
	}
	return matchTrustedEd25519("exception", s.SignerKey, s.Signature, []byte(s.Digest), trusted)
}

// Revoke marks the exception as explicitly revoked at now with a mandatory reason.
func (s *SignedSecurityException) Revoke(reason string, now time.Time) error {
	clean, err := cleanApprovalText("revokedReason", reason, true)
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s.Revoked = true
	s.RevokedAt = &now
	s.RevokedReason = clean
	return s.Verify()
}

// Evaluate checks integrity, revocation, optional trusted Ed25519 signature, and expiry/scope rules.
func (s *SignedSecurityException) Evaluate(now time.Time, trusted []ed25519.PublicKey) ExceptionEvaluation {
	if err := s.Verify(); err != nil {
		return ExceptionEvaluation{Status: ExceptionInvalid, Usable: false, Findings: []string{err.Error()}}
	}
	name := s.Exception.Metadata.Name
	if s.Revoked {
		return ExceptionEvaluation{
			Name:     name,
			Status:   ExceptionRevoked,
			Usable:   false,
			Findings: []string{fmt.Sprintf("revoked at %s: %s", s.RevokedAt.Format(time.RFC3339), s.RevokedReason)},
		}
	}
	if len(trusted) > 0 {
		if err := s.VerifySignature(trusted); err != nil {
			return ExceptionEvaluation{Name: name, Status: ExceptionUnapproved, Usable: false, Findings: []string{err.Error()}}
		}
	}
	return EvaluateSecurityExceptions([]*SecurityException{s.Exception}, now)[0]
}

// ParseSignedSecurityException strictly decodes and verifies a YAML or JSON SignedSecurityException.
func ParseSignedSecurityException(b []byte) (*SignedSecurityException, error) {
	if len(b) > maxSignedExceptionSize {
		return nil, errors.New("signed security exception exceeds maximum size")
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("signed security exception is not valid YAML: %w", err)
	}
	s := &SignedSecurityException{}
	unknown, err := kjson.UnmarshalStrict(j, s)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("signed security exception is invalid: %w", err)
	}
	if err := s.Verify(); err != nil {
		return nil, err
	}
	return s, nil
}

// SaveSignedSecurityException writes s exclusively (0600) through os.OpenRoot without overwriting.
func SaveSignedSecurityException(path string, s *SignedSecurityException) error {
	if err := s.Verify(); err != nil {
		return err
	}
	if _, err := json.Marshal(s); err != nil {
		return err
	}
	return writeExclusiveJSON(path, s, maxSignedExceptionSize)
}

// LoadSignedSecurityException reads and verifies a bounded regular SignedSecurityException file.
func LoadSignedSecurityException(path string) (*SignedSecurityException, error) {
	b, err := readBoundedFile("signed security exception", path, maxSignedExceptionSize)
	if err != nil {
		return nil, err
	}
	return ParseSignedSecurityException(b)
}
