package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"
)

func TestSignedSecurityExceptionLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 18, 0, 0, 0, time.UTC)
	exp := now.Add(30 * 24 * time.Hour)
	ex := &SecurityException{
		APIVersion: SecurityExceptionAPIVersion,
		Kind:       SecurityExceptionKind,
		Metadata:   IntentMetadata{Name: "legacy-ex"},
		Spec: SecurityExceptionSpec{
			Workload:         "payments/api",
			Control:          "non-root",
			Justification:    "vendor binary",
			Owner:            "payments",
			ExpiresAt:        &exp,
			ApprovalRequired: true,
			ApprovedBy:       "alice",
		},
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := NewSignedSecurityException(ex)
	if err != nil {
		t.Fatal(err)
	}
	if err := signed.Sign(priv); err != nil {
		t.Fatal(err)
	}

	// Save and reload via os.OpenRoot.
	p := filepath.Join(t.TempDir(), "ex.json")
	if err := SaveSignedSecurityException(p, signed); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSignedSecurityException(p)
	if err != nil {
		t.Fatal(err)
	}

	// Valid under trusted key; unapproved under untrusted key.
	evOK := loaded.Evaluate(now, []ed25519.PublicKey{pub})
	if !evOK.Usable || evOK.Status != ExceptionActive {
		t.Fatalf("expected active signed exception: %+v", evOK)
	}
	evBad := loaded.Evaluate(now, []ed25519.PublicKey{otherPub})
	if evBad.Usable || evBad.Status != ExceptionUnapproved {
		t.Fatalf("expected untrusted signer rejection: %+v", evBad)
	}

	// Revocation immediately invalidates the exception even before expiry.
	if err := loaded.Revoke("migrated to rootless image", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	evRev := loaded.Evaluate(now.Add(time.Hour), []ed25519.PublicKey{pub})
	if evRev.Usable || evRev.Status != ExceptionRevoked {
		t.Fatalf("expected revoked status: %+v", evRev)
	}
}
