package registrar

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

const good = `{"data":{"legalPerson":{"legalName":["Org (TEST)"]},"identifier":[{"identifier":"VATES-A"}],
	"services":[{"serviceTradeName":"Portal (TEST)","status":"active"}]}}`

func TestService(t *testing.T) {
	status, body := http.StatusOK, ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	client := New(server.URL, server.Client())
	address := server.URL + "/wrp/VATES-A/services/portal"
	jws := func(payload string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
	}

	body = jws(good)
	service, err := client.Service(t.Context(), address)
	if want := (Service{LegalName: "Org (TEST)", EntityID: "VATES-A", TradeName: "Portal (TEST)", Status: Active}); err != nil || service != want {
		t.Errorf("%+v, %v", service, err)
	}
	for name, bad := range map[string]string{
		"not a JWS": good, "not base64": "a.!.b", "not JSON": jws("x"), "no data": jws("{}"),
		"another entity": jws(`{"data":{"legalPerson":{"legalName":["A"]},"identifier":[{"identifier":"VATES-B"}],"services":[{}]}}`),
		"no service":     jws(`{"data":{"legalPerson":{"legalName":["A"]},"identifier":[{"identifier":"VATES-A"}],"services":[]}}`),
	} {
		body = bad
		if _, err := client.Service(t.Context(), address); err == nil {
			t.Error(name)
		}
	}
	for _, other := range []string{
		"https://other.example/wrp/VATES-A/services/portal", server.URL + "/wrp/VATES-A", server.URL + "/wrp/VATES-A/services/",
		address + "?x=1", address + "/more", "", server.URL + "/wrp/%56ATES-A/services/portal", server.URL + "/wrp/../services/portal/..",
	} {
		if _, err := client.Service(t.Context(), other); !errors.Is(err, ErrAddress) {
			t.Errorf("%q: %v", other, err)
		}
	}
	status = http.StatusNotFound
	if _, err := client.Service(t.Context(), address); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	status = http.StatusBadGateway
	if _, err := client.Service(t.Context(), address); err == nil || errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}
