package shared

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const testSubject = "wimse://example.com/bin/client"

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signWIT signs the claims as a JWT with the given key, kid and typ
func signWIT(t *testing.T, key *ecdsa.PrivateKey, kid, typ string, claims map[string]any) string {
	t.Helper()
	opts := new(jose.SignerOptions)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       jose.JSONWebKey{Key: key, KeyID: kid},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func witClaims(workloadKey *ecdsa.PublicKey) map[string]any {
	return map[string]any{
		"iss": "wimse://example.com",
		"sub": testSubject,
		"exp": jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		"jti": "jti",
		"cnf": map[string]any{
			"jwk": jose.JSONWebKey{Key: workloadKey, Algorithm: "ES256", Use: "sig"},
		},
	}
}

func TestVerifyWIT(t *testing.T) {
	authority := newKey(t, elliptic.P256())
	otherAuthority := newKey(t, elliptic.P256())
	workload := newKey(t, elliptic.P256())

	trustDomain := spiffeid.RequireTrustDomainFromString("example.com")
	bundle := jwtbundle.FromJWTAuthorities(trustDomain, map[string]crypto.PublicKey{"kid": authority.Public()})
	twoAuthorities := jwtbundle.FromJWTAuthorities(trustDomain, map[string]crypto.PublicKey{
		"kid":   authority.Public(),
		"other": otherAuthority.Public(),
	})

	with := func(key string, value any) map[string]any {
		claims := witClaims(&workload.PublicKey)
		if value == nil {
			delete(claims, key)
		} else {
			claims[key] = value
		}
		return claims
	}
	cnf := func(jwk any) map[string]any {
		return with("cnf", map[string]any{"jwk": jwk})
	}

	tests := []struct {
		name    string
		token   string
		bundles jwtbundle.Source
		wantErr string
	}{
		{
			name:  "valid",
			token: signWIT(t, authority, "kid", witType, witClaims(&workload.PublicKey)),
		},
		{
			name:  "valid with spiffe subject",
			token: signWIT(t, authority, "kid", witType, with("sub", "spiffe://example.com/bin/client")),
		},
		{
			name:  "valid with the application/ prefix on typ",
			token: signWIT(t, authority, "kid", "application/wit+jwt", witClaims(&workload.PublicKey)),
		},
		{
			name:  "valid with typ in another case",
			token: signWIT(t, authority, "kid", "WIT+JWT", witClaims(&workload.PublicKey)),
		},
		{
			name:  "valid when expired within the clock skew leeway",
			token: signWIT(t, authority, "kid", witType, with("exp", jwt.NewNumericDate(time.Now().Add(-clockSkewLeeway/2)))),
		},
		{
			name:  "valid when nbf is ahead within the clock skew leeway",
			token: signWIT(t, authority, "kid", witType, with("nbf", jwt.NewNumericDate(time.Now().Add(clockSkewLeeway/2)))),
		},
		{
			name:  "valid without kid when the bundle has one authority",
			token: signWIT(t, authority, "", witType, witClaims(&workload.PublicKey)),
		},
		{
			// A workload minting its own WIT around its own key
			name:    "signed by the workload's own key",
			token:   signWIT(t, workload, "kid", witType, witClaims(&workload.PublicKey)),
			wantErr: "invalid token signature",
		},
		{
			name:    "signed by an authority outside the bundle",
			token:   signWIT(t, otherAuthority, "other", witType, witClaims(&workload.PublicKey)),
			wantErr: `no authority "other"`,
		},
		{
			name:    "no kid and more than one authority",
			token:   signWIT(t, authority, "", witType, witClaims(&workload.PublicKey)),
			bundles: twoAuthorities,
			wantErr: "token has no kid",
		},
		{
			name:    "subject in a trust domain with no bundle",
			token:   signWIT(t, authority, "kid", witType, with("sub", "wimse://other.org/bin/client")),
			wantErr: "no trust bundle",
		},
		{
			name:    "missing subject",
			token:   signWIT(t, authority, "kid", witType, with("sub", nil)),
			wantErr: "missing sub",
		},
		{
			name:    "subject with an unsupported scheme",
			token:   signWIT(t, authority, "kid", witType, with("sub", "https://example.com/bin/client")),
			wantErr: "unsupported sub scheme",
		},
		{
			name:    "wrong typ",
			token:   signWIT(t, authority, "kid", "JWT", witClaims(&workload.PublicKey)),
			wantErr: "unexpected typ",
		},
		{
			name:    "typ of another application type",
			token:   signWIT(t, authority, "kid", "application/jwt", witClaims(&workload.PublicKey)),
			wantErr: "unexpected typ",
		},
		{
			name:    "missing typ",
			token:   signWIT(t, authority, "kid", "", witClaims(&workload.PublicKey)),
			wantErr: "unexpected typ",
		},
		{
			name:    "expired",
			token:   signWIT(t, authority, "kid", witType, with("exp", jwt.NewNumericDate(time.Now().Add(-2*clockSkewLeeway)))),
			wantErr: "token expired",
		},
		{
			name:    "missing exp",
			token:   signWIT(t, authority, "kid", witType, with("exp", nil)),
			wantErr: "missing exp",
		},
		{
			name:    "not yet valid",
			token:   signWIT(t, authority, "kid", witType, with("nbf", jwt.NewNumericDate(time.Now().Add(2*clockSkewLeeway)))),
			wantErr: "token not valid before",
		},
		{
			name:    "missing cnf",
			token:   signWIT(t, authority, "kid", witType, with("cnf", nil)),
			wantErr: "missing cnf.jwk",
		},
		{
			name:    "cnf.jwk without alg",
			token:   signWIT(t, authority, "kid", witType, cnf(jose.JSONWebKey{Key: &workload.PublicKey})),
			wantErr: "unsupported cnf.jwk alg",
		},
		{
			name:    "cnf.jwk on another curve",
			token:   signWIT(t, authority, "kid", witType, cnf(jose.JSONWebKey{Key: &newKey(t, elliptic.P384()).PublicKey, Algorithm: "ES256"})),
			wantErr: "not a P-256 public key",
		},
		{
			name:    "cnf.jwk holding a private key",
			token:   signWIT(t, authority, "kid", witType, cnf(jose.JSONWebKey{Key: workload, Algorithm: "ES256"})),
			wantErr: "not a P-256 public key",
		},
		{
			name:    "not a JWT",
			token:   "not-a-token",
			wantErr: "unable to parse token",
		},
		{
			name:    "empty",
			token:   "",
			wantErr: "unable to parse token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bundles := tt.bundles
			if bundles == nil {
				bundles = bundle
			}
			wit, err := VerifyWIT(tt.token, bundles)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got none", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %q", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !wit.Key.Equal(&workload.PublicKey) {
				t.Error("returned key is not the key in cnf.jwk")
			}
			if wit.TrustDomain != trustDomain {
				t.Errorf("unexpected trust domain %q", wit.TrustDomain)
			}
		})
	}
}

func TestVerifyWITRejectsTamperedPayload(t *testing.T) {
	authority := newKey(t, elliptic.P256())
	workload := newKey(t, elliptic.P256())
	attacker := newKey(t, elliptic.P256())

	trustDomain := spiffeid.RequireTrustDomainFromString("example.com")
	bundle := jwtbundle.FromJWTAuthorities(trustDomain, map[string]crypto.PublicKey{"kid": authority.Public()})

	// Keep the header and signature of a genuine WIT and swap in a payload
	// carrying the attacker's key
	genuine := strings.Split(signWIT(t, authority, "kid", witType, witClaims(&workload.PublicKey)), ".")
	forged := strings.Split(signWIT(t, attacker, "kid", witType, witClaims(&attacker.PublicKey)), ".")
	token := strings.Join([]string{genuine[0], forged[1], genuine[2]}, ".")

	if _, err := VerifyWIT(token, bundle); err == nil || !strings.Contains(err.Error(), "invalid token signature") {
		t.Fatalf("expected a signature error, got %v", err)
	}
}
