// Package registrar reads the national register of wallet-relying parties
// (EC TS5): an access certificate names one of its services.
package registrar

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Status of a service in the register.
const (
	Active    = "active"
	Suspended = "suspended"
	Revoked   = "revoked"
)

const maxAnswer = 1 << 20

var (
	// ErrNotFound: the register has no such service.
	ErrNotFound = errors.New("the service is not in the register")
	// ErrAddress: it is not the address of a service of this register.
	ErrAddress = errors.New("not the address of a service of the register: <register>/wrp/<entity>/services/<service>")
)

// Service of an entity, as the register names it.
type Service struct {
	LegalName string
	EntityID  string
	TradeName string
	Status    string
}

// Client of one register.
type Client struct {
	base string
	http *http.Client
}

// New is the client of the register at base.
func New(base string, client *http.Client) *Client { return &Client{base: base, http: client} }

// EntityOf gives the entity that the address of a service names.
func (c *Client) EntityOf(address string) (string, error) {
	entity, _, err := c.split(address)
	return entity, err
}

func (c *Client) split(address string) (entity, service string, err error) {
	rest, ours := strings.CutPrefix(address, c.base+"/wrp/")
	parts := strings.Split(rest, "/")
	if !ours || len(parts) != 3 || parts[1] != "services" {
		return "", "", ErrAddress
	}
	entity, errEntity := url.PathUnescape(parts[0])
	service, errService := url.PathUnescape(parts[2])
	// Only one way to write each address: the certificate has it as it is.
	if errEntity != nil || errService != nil || entity == "" || service == "" || c.address(entity, service) != address {
		return "", "", ErrAddress
	}
	return entity, service, nil
}

func (c *Client) address(entity, service string) string {
	return c.base + "/wrp/" + url.PathEscape(entity) + "/services/" + url.PathEscape(service)
}

// Service at address. The register signs its answer, but the CA trusts the
// connection: it asks one address of its configuration, with TLS.
func (c *Client) Service(ctx context.Context, address string) (Service, error) {
	entity, service, err := c.split(address)
	if err != nil {
		return Service{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.address(entity, service), nil)
	if err != nil {
		return Service{}, ErrAddress
	}
	response, err := c.http.Do(request)
	if err != nil {
		return Service{}, fmt.Errorf("ask the register: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return Service{}, ErrNotFound
	default:
		return Service{}, fmt.Errorf("ask the register: HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return Service{}, fmt.Errorf("read the register: %w", err)
	}
	return parse(string(body), entity)
}

func parse(jws, entity string) (Service, error) {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return Service{}, errors.New("the answer of the register is not a JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Service{}, errors.New("the answer of the register is not a JWS")
	}
	var answer struct {
		Data json.RawMessage `json:"data"`
	}
	type party struct {
		LegalPerson struct {
			LegalName []string `json:"legalName"`
		} `json:"legalPerson"`
		Identifier []struct {
			Identifier string `json:"identifier"`
		} `json:"identifier"`
		Services []struct {
			TradeName string `json:"serviceTradeName"`
			Status    string `json:"status"`
		} `json:"services"`
	}
	if err := json.Unmarshal(payload, &answer); err != nil {
		return Service{}, fmt.Errorf("the answer of the register: %w", err)
	}
	// The register can answer with the entity or with a list of one.
	var list []party
	if err := json.Unmarshal(answer.Data, &list); err != nil {
		var one party
		if err := json.Unmarshal(answer.Data, &one); err != nil {
			return Service{}, fmt.Errorf("the answer of the register: %w", err)
		}
		list = []party{one}
	}
	if len(list) != 1 || len(list[0].Services) != 1 || len(list[0].LegalPerson.LegalName) == 0 {
		return Service{}, errors.New("the answer of the register does not have one service")
	}
	p := list[0]
	for _, id := range p.Identifier {
		if id.Identifier == entity {
			return Service{
				LegalName: p.LegalPerson.LegalName[0], EntityID: entity, TradeName: p.Services[0].TradeName, Status: p.Services[0].Status,
			}, nil
		}
	}
	return Service{}, errors.New("the register answers with another entity")
}
