// Package auth lets in only the administrators: an access token of the team's
// Keycloak realm, for the console's audience, with the group pki-operators
// (fikua-docs ADR 0024, section 4).
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

var (
	// ErrInvalid: no token, or not a valid one.
	ErrInvalid = errors.New("invalid token")
	// ErrForbidden: a valid token of someone who is not an administrator.
	ErrForbidden = errors.New("not in the administrators' group")
	// ErrUnavailable: the realm's keys cannot be read, so no token can be checked.
	ErrUnavailable = errors.New("the realm's keys cannot be read")
)

// Administrator is the owner of a token.
type Administrator struct {
	ID   string // the token's subject, a pseudonym
	Name string
}

// Verifier checks the access tokens.
type Verifier struct {
	tokens *oidc.IDTokenVerifier
	group  string
}

// NewVerifier accepts tokens of issuer for audience with group. The keys are
// read from jwksURL with client when a token needs them.
func NewVerifier(ctx context.Context, client *http.Client, issuer, jwksURL, audience, group string) *Verifier {
	remote := oidc.NewRemoteKeySet(oidc.ClientContext(ctx, client), jwksURL)
	return &Verifier{group: group, tokens: oidc.NewVerifier(issuer, keySet{remote}, &oidc.Config{
		ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
	})}
}

type failure struct{}

// keySet notes in the context that the keys could not be read: the verifier
// drops the cause of a failure.
type keySet struct{ oidc.KeySet }

func (k keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.KeySet.VerifySignature(ctx, jwt)
	if err != nil && strings.HasPrefix(err.Error(), "fetching keys") {
		if unavailable, ok := ctx.Value(failure{}).(*error); ok {
			*unavailable = err
		}
	}
	return payload, err
}

// Administrator checks the request's bearer token. With ErrForbidden it also
// says who it is.
func (v *Verifier) Administrator(r *http.Request) (Administrator, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || raw == "" {
		return Administrator{}, ErrInvalid
	}
	var unavailable error
	token, err := v.tokens.Verify(context.WithValue(r.Context(), failure{}, &unavailable), raw)
	if unavailable != nil {
		return Administrator{}, fmt.Errorf("%w: %w", ErrUnavailable, unavailable)
	}
	if err != nil {
		return Administrator{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var claims struct {
		Name   string   `json:"name"`
		Groups []string `json:"groups"`
	}
	if err := token.Claims(&claims); err != nil || token.Subject == "" {
		return Administrator{}, fmt.Errorf("%w: its claims", ErrInvalid)
	}
	admin := Administrator{ID: token.Subject, Name: claims.Name}
	if !slices.Contains(claims.Groups, v.group) {
		return admin, ErrForbidden
	}
	return admin, nil
}
