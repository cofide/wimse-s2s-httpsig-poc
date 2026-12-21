package shared

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// witType is the media type a WIT conveys in its typ JOSE header
const witType = "wit+jwt"

// clockSkewLeeway is how far the local clock may differ from the issuer's
// when checking the exp and nbf claims
const clockSkewLeeway = 30 * time.Second

// VerifiedWIT holds the contents of a WIT whose signature has been verified
// against the trust bundle of the trust domain named in its subject
type VerifiedWIT struct {
	// Subject is the Workload Identifier in the sub claim
	Subject string
	// TrustDomain is the trust domain of the Workload Identifier
	TrustDomain spiffeid.TrustDomain
	// Expiry is the time in the exp claim
	Expiry time.Time
	// Key is the public key in the cnf claim. The HTTP message signature
	// is verified with it.
	Key *ecdsa.PublicKey
}

// VerifyWIT validates a workload identity token against the trust bundles in
// the given source and returns its verified contents. Nothing in the token may
// be relied on unless it returns without error.
//
// Validation follows
// https://www.ietf.org/archive/id/draft-ietf-wimse-workload-creds-03.html#section-5.1.3
// and additionally rejects a token outside its exp and nbf window, allowing
// for clockSkewLeeway.
func VerifyWIT(token string, bundles jwtbundle.Source) (*VerifiedWIT, error) {
	if bundles == nil {
		return nil, errors.New("no trust bundle source")
	}

	// The token is a single well-formed JWT using JWS compact serialization
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("unable to parse token: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("token must have exactly one signature")
	}
	header := jws.Signatures[0].Protected

	// The typ JOSE header parameter conveys a media type of wit+jwt
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); !isWITType(typ) {
		return nil, fmt.Errorf("unexpected typ %q", typ)
	}

	// The trust domain of the subject selects the trust anchors. The subject is
	// not yet verified here: it only picks which trusted keys the signature is
	// checked against.
	var unverified struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &unverified); err != nil {
		return nil, fmt.Errorf("invalid payload: %w", err)
	}
	trustDomain, err := trustDomainFromWorkloadID(unverified.Sub)
	if err != nil {
		return nil, err
	}
	bundle, err := bundles.GetJWTBundleForTrustDomain(trustDomain)
	if err != nil {
		return nil, fmt.Errorf("no trust bundle for %q: %w", trustDomain, err)
	}

	var authority any
	if header.KeyID != "" {
		key, ok := bundle.FindJWTAuthority(header.KeyID)
		if !ok {
			return nil, fmt.Errorf("no authority %q in trust bundle for %q", header.KeyID, trustDomain)
		}
		authority = key
	} else {
		// Without a kid the key is only unambiguous if there is exactly one
		authorities := bundle.JWTAuthorities()
		if len(authorities) != 1 {
			return nil, fmt.Errorf("token has no kid and trust bundle for %q has %d authorities", trustDomain, len(authorities))
		}
		for _, key := range authorities {
			authority = key
		}
	}

	payload, err := jws.Verify(authority)
	if err != nil {
		return nil, fmt.Errorf("invalid token signature: %w", err)
	}

	var claims struct {
		Sub string           `json:"sub"`
		Exp *jwt.NumericDate `json:"exp"`
		Nbf *jwt.NumericDate `json:"nbf"`
		Cnf struct {
			Jwk *jose.JSONWebKey `json:"jwk"`
		} `json:"cnf"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("invalid payload: %w", err)
	}

	now := time.Now()
	if claims.Exp == nil {
		return nil, errors.New("missing exp")
	}
	if !now.Before(claims.Exp.Time().Add(clockSkewLeeway)) {
		return nil, fmt.Errorf("token expired at %s", claims.Exp.Time().Format(time.RFC3339))
	}
	if claims.Nbf != nil && now.Add(clockSkewLeeway).Before(claims.Nbf.Time()) {
		return nil, fmt.Errorf("token not valid before %s", claims.Nbf.Time().Format(time.RFC3339))
	}

	// The cnf claim is present and contains a jwk object with an alg member
	jwk := claims.Cnf.Jwk
	if jwk == nil {
		return nil, errors.New("missing cnf.jwk")
	}
	if jwk.Algorithm != string(jose.ES256) {
		return nil, fmt.Errorf("unsupported cnf.jwk alg %q", jwk.Algorithm)
	}
	key, ok := jwk.Key.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("cnf.jwk is not a P-256 public key")
	}

	return &VerifiedWIT{
		Subject:     claims.Sub,
		TrustDomain: trustDomain,
		Expiry:      claims.Exp.Time(),
		Key:         key,
	}, nil
}

// isWITType reports whether a typ header value names the wit+jwt media type.
// Media type names are case-insensitive and the application/ prefix is
// optional, per https://www.rfc-editor.org/rfc/rfc7515#section-4.1.9
func isWITType(typ string) bool {
	return strings.TrimPrefix(strings.ToLower(typ), "application/") == witType
}

// trustDomainFromWorkloadID returns the trust domain of a Workload Identifier,
// which minispire issues in either wimse:// or spiffe:// form
func trustDomainFromWorkloadID(id string) (spiffeid.TrustDomain, error) {
	if id == "" {
		return spiffeid.TrustDomain{}, errors.New("missing sub")
	}
	u, err := url.Parse(id)
	if err != nil {
		return spiffeid.TrustDomain{}, fmt.Errorf("invalid sub: %w", err)
	}
	if u.Scheme != "wimse" && u.Scheme != "spiffe" {
		return spiffeid.TrustDomain{}, fmt.Errorf("unsupported sub scheme %q", u.Scheme)
	}
	if u.User != nil || u.Host == "" {
		return spiffeid.TrustDomain{}, errors.New("invalid sub authority")
	}
	trustDomain, err := spiffeid.TrustDomainFromString(u.Host)
	if err != nil {
		return spiffeid.TrustDomain{}, fmt.Errorf("invalid sub trust domain: %w", err)
	}
	return trustDomain, nil
}
