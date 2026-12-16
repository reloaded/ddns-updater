package namesilo

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"sync"
	"testing"

	"github.com/qdm12/ddns-updater/internal/provider/errors"
	"github.com/qdm12/ddns-updater/pkg/publicip/ipversion"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_New_cleanup_flag(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		data    string
		cleanup bool
	}{
		"absent_defaults_false": {
			data:    `{"key":"abc"}`,
			cleanup: false,
		},
		"explicit_false": {
			data:    `{"key":"abc","cleanup":false}`,
			cleanup: false,
		},
		"explicit_true": {
			data:    `{"key":"abc","cleanup":true}`,
			cleanup: true,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider, err := New(json.RawMessage(tc.data), "vpn.example.com", "vpn",
				ipversion.IP4, netip.Prefix{})
			require.NoError(t, err)
			assert.Equal(t, tc.cleanup, provider.StaleRecordCleanup())
		})
	}
}

func Test_New_api_path_not_valid(t *testing.T) {
	t.Parallel()

	// The API key is in the URL of every call, so anything but the two known
	// paths must be refused before a request can be built from it.
	testCases := map[string]string{
		"empty":            "",
		"no_leading_slash": "apibatch",
		"trailing_slash":   "/apibatch/",
		"uppercase":        "/APIBATCH",
		"surrounding_text": " /apibatch",
		"longer_path":      "/api/../other",
		"unknown_path":     "/other",
		"other_host":       "//example.com/api",
		"full_url":         "https://example.com/api",
		"with_query":       "/api?x=",
	}

	for name, apiPath := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(map[string]string{"key": "test-key", "api_path": apiPath})
			require.NoError(t, err)

			provider, err := New(data, "example.com", "vpn", ipversion.IP4, netip.Prefix{})

			assert.Nil(t, provider)
			require.ErrorIs(t, err, errors.ErrAPIPathNotValid)
			assert.NotContains(t, err.Error(), "test-key")
		})
	}
}

func Test_hostMatches(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		owner      string
		domain     string
		recordHost string
		match      bool
	}{
		// NameSilo returns the relative host (just the owner label).
		"relative_owner": {
			owner: "vpn", domain: "example.com", recordHost: "vpn", match: true,
		},
		"relative_owner_uppercase": {
			owner: "vpn", domain: "example.com", recordHost: "VPN", match: true,
		},
		"relative_owner_mismatch": {
			owner: "vpn", domain: "example.com", recordHost: "other", match: false,
		},
		// Defensive: accept the fully-qualified form too.
		"fqdn_fallback": {
			owner: "vpn", domain: "example.com", recordHost: "vpn.example.com", match: true,
		},
		"fqdn_trailing_dot": {
			owner: "vpn", domain: "example.com", recordHost: "vpn.example.com.", match: true,
		},
		"fqdn_wrong_domain": {
			owner: "vpn", domain: "example.com", recordHost: "vpn.example.net", match: false,
		},
		// Apex: owner "@" maps to an empty relative host.
		"apex_empty_host": {
			owner: "@", domain: "example.com", recordHost: "", match: true,
		},
		"apex_fqdn": {
			owner: "@", domain: "example.com", recordHost: "example.com", match: true,
		},
		"apex_vs_subdomain": {
			owner: "@", domain: "example.com", recordHost: "vpn", match: false,
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := &Provider{owner: tc.owner, domain: tc.domain}
			assert.Equal(t, tc.match, p.hostMatches(tc.recordHost))
		})
	}
}

// stubServer fakes the NameSilo HTTP API so we can drive Update() through every
// arm of the reconcile state machine without touching the network. Each request
// path it has a handler for is counted, and dnsListRecords serves whatever is in
// the records slice at call time — mutations apply to that slice so subsequent
// calls (e.g. a follow-up dnsListRecords) would see the updated state.
type stubServer struct {
	t       *testing.T
	mu      sync.Mutex
	records []resourceRecord
	calls   map[string]int
	server  *httptest.Server
}

type resourceRecord struct {
	ID    string `json:"record_id"`
	Type  string `json:"type"`
	Host  string `json:"host"`
	Value string `json:"value"`
}

type reply struct {
	Code    string           `json:"code"`
	Detail  string           `json:"detail"`
	Records []resourceRecord `json:"resource_record,omitempty"`
}

func newStub(t *testing.T, records []resourceRecord) *stubServer {
	t.Helper()
	s := &stubServer{
		t:       t,
		records: records,
		calls:   map[string]int{},
	}
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.server.Close)
	return s
}

func (s *stubServer) callCount(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[path]
}

func (s *stubServer) allCalls() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.calls)
}

func (s *stubServer) currentRecords() []resourceRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]resourceRecord, len(s.records))
	copy(out, s.records)
	return out
}

func (s *stubServer) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.calls[r.URL.Path]++
	q := r.URL.Query()

	switch path.Base(r.URL.Path) {
	case "dnsListRecords":
		writeJSON(s.t, w, reply{Code: "300", Detail: "success", Records: s.records})
	case "dnsAddRecord":
		// NameSilo stores and later returns the relative host (the rrhost
		// value, i.e. just the owner label), not the FQDN.
		s.records = append(s.records, resourceRecord{
			ID:    "new-" + q.Get("rrvalue"),
			Type:  q.Get("rrtype"),
			Host:  q.Get("rrhost"),
			Value: q.Get("rrvalue"),
		})
		writeJSON(s.t, w, reply{Code: "300", Detail: "success"})
	case "dnsUpdateRecord":
		rrid := q.Get("rrid")
		for i := range s.records {
			if s.records[i].ID == rrid {
				s.records[i].Value = q.Get("rrvalue")
				break
			}
		}
		writeJSON(s.t, w, reply{Code: "300", Detail: "success"})
	case "dnsDeleteRecord":
		rrid := q.Get("rrid")
		kept := s.records[:0]
		for _, rec := range s.records {
			if rec.ID != rrid {
				kept = append(kept, rec)
			}
		}
		s.records = kept
		writeJSON(s.t, w, reply{Code: "300", Detail: "success"})
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, r reply) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(struct {
		Reply reply `json:"reply"`
	}{Reply: r})
	require.NoError(t, err)
}

// providerForStub wires a Provider whose API endpoint points at the stub. The
// real createRequestURL hardcodes www.namesilo.com, so we wrap the httptest URL
// into a transport that rewrites the host on outbound requests. Both domain
// and owner are fixed (example.com / vpn) — the failure modes we care about
// live in the (host, type) reconcile logic, not in the routing.
func providerForStub(t *testing.T, stub *stubServer) (*Provider, *http.Client) {
	t.Helper()
	return providerForStubWithSettings(t, stub, `{"key":"test-key"}`)
}

func providerForStubWithSettings(t *testing.T, stub *stubServer, settings string) (*Provider, *http.Client) {
	t.Helper()

	provider, err := New(json.RawMessage(settings), "example.com", "vpn", ipversion.IP4, netip.Prefix{})
	require.NoError(t, err)

	stubURL, err := url.Parse(stub.server.URL)
	require.NoError(t, err)

	client := &http.Client{
		Transport: rewriteTransport{
			target: stubURL,
			inner:  http.DefaultTransport,
		},
	}
	return provider, client
}

type rewriteTransport struct {
	target *url.URL
	inner  http.RoundTripper
}

func (rt rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = rt.target.Scheme
	req.URL.Host = rt.target.Host
	req.Host = rt.target.Host
	return rt.inner.RoundTrip(req)
}

// Test_Update_api_path checks that each of the four API calls goes to the
// chosen path and to no other, and that the default is /apibatch.
func Test_Update_api_path(t *testing.T) {
	t.Parallel()

	testCases := map[string]struct {
		settings string
		apiPath  string
	}{
		"default": {
			settings: `{"key":"test-key"}`,
			apiPath:  "/apibatch",
		},
		"apibatch": {
			settings: `{"key":"test-key","api_path":"/apibatch"}`,
			apiPath:  "/apibatch",
		},
		"api": {
			settings: `{"key":"test-key","api_path":"/api"}`,
			apiPath:  "/api",
		},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			newIP := netip.MustParseAddr("1.1.1.3")

			// No record: list, then add.
			stub := newStub(t, nil)
			provider, client := providerForStubWithSettings(t, stub, tc.settings)
			_, err := provider.Update(context.Background(), client, newIP)
			require.NoError(t, err)
			assert.Equal(t, map[string]int{
				tc.apiPath + "/dnsListRecords": 1,
				tc.apiPath + "/dnsAddRecord":   1,
			}, stub.allCalls())

			// Two outdated records: list, delete one, update the other.
			stub = newStub(t, []resourceRecord{
				{ID: "a", Type: "A", Host: "vpn", Value: "1.1.1.1"},
				{ID: "b", Type: "A", Host: "vpn", Value: "1.1.1.2"},
			})
			provider, client = providerForStubWithSettings(t, stub, tc.settings)
			_, err = provider.Update(context.Background(), client, newIP)
			require.NoError(t, err)
			assert.Equal(t, map[string]int{
				tc.apiPath + "/dnsListRecords":  1,
				tc.apiPath + "/dnsDeleteRecord": 1,
				tc.apiPath + "/dnsUpdateRecord": 1,
			}, stub.allCalls())
		})
	}
}

func Test_Update_creates_record_when_missing(t *testing.T) {
	t.Parallel()

	stub := newStub(t, nil)
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.1")
	got, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)
	assert.Equal(t, newIP, got)

	assert.Equal(t, 1, stub.callCount("/apibatch/dnsAddRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsUpdateRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsDeleteRecord"))

	current := stub.currentRecords()
	require.Len(t, current, 1)
	assert.Equal(t, "vpn", current[0].Host) // NameSilo stores the relative host
	assert.Equal(t, "1.1.1.1", current[0].Value)
}

func Test_Update_updates_existing_record_on_ip_change(t *testing.T) {
	t.Parallel()

	stub := newStub(t, []resourceRecord{{
		ID: "abc", Type: "A", Host: "vpn", Value: "1.1.1.1",
	}})
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.2")
	got, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)
	assert.Equal(t, newIP, got)

	assert.Equal(t, 1, stub.callCount("/apibatch/dnsUpdateRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsAddRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsDeleteRecord"))

	current := stub.currentRecords()
	require.Len(t, current, 1)
	assert.Equal(t, "1.1.1.2", current[0].Value)
}

// Test_Update_deletes_duplicates_left_by_old_buggy_versions guards against the
// reported regression: WAN-IP flap left a stale A record behind alongside the
// new one. The reconciler must converge to a single record on the next run.
func Test_Update_deletes_duplicates_left_by_old_buggy_versions(t *testing.T) {
	t.Parallel()

	stub := newStub(t, []resourceRecord{
		{ID: "old", Type: "A", Host: "vpn", Value: "1.1.1.1"},
		{ID: "new", Type: "A", Host: "vpn", Value: "1.1.1.2"},
	})
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.2")
	got, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)
	assert.Equal(t, newIP, got)

	assert.Equal(t, 1, stub.callCount("/apibatch/dnsDeleteRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsAddRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsUpdateRecord"))

	current := stub.currentRecords()
	require.Len(t, current, 1)
	assert.Equal(t, "new", current[0].ID)
	assert.Equal(t, "1.1.1.2", current[0].Value)
}

func Test_Update_noop_when_record_already_correct(t *testing.T) {
	t.Parallel()

	stub := newStub(t, []resourceRecord{{
		ID: "abc", Type: "A", Host: "vpn", Value: "1.1.1.1",
	}})
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.1")
	got, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)
	assert.Equal(t, newIP, got)

	assert.Equal(t, 0, stub.callCount("/apibatch/dnsUpdateRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsAddRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsDeleteRecord"))
}

// Test_Update_matches_fqdn_host_defensively covers the fallback where the API
// returns a fully-qualified, mixed-case, trailing-dot host instead of the
// relative one. It must still match the existing record (update, not add).
func Test_Update_matches_fqdn_host_defensively(t *testing.T) {
	t.Parallel()

	stub := newStub(t, []resourceRecord{{
		ID: "abc", Type: "A", Host: "VPN.Example.com.", Value: "1.1.1.1",
	}})
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.2")
	got, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)
	assert.Equal(t, newIP, got)

	assert.Equal(t, 1, stub.callCount("/apibatch/dnsUpdateRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsAddRecord"),
		"a host string mismatch must NOT cause a duplicate add")
}

func Test_Update_deletes_extras_and_updates_when_no_existing_matches_newIP(t *testing.T) {
	t.Parallel()

	stub := newStub(t, []resourceRecord{
		{ID: "stale-a", Type: "A", Host: "vpn", Value: "1.1.1.1"},
		{ID: "stale-b", Type: "A", Host: "vpn", Value: "5.5.5.5"},
	})
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.2")
	got, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)
	assert.Equal(t, newIP, got)

	assert.Equal(t, 1, stub.callCount("/apibatch/dnsDeleteRecord"))
	assert.Equal(t, 1, stub.callCount("/apibatch/dnsUpdateRecord"))

	current := stub.currentRecords()
	require.Len(t, current, 1)
	assert.Equal(t, "1.1.1.2", current[0].Value)
}

func Test_Update_ignores_unrelated_records(t *testing.T) {
	t.Parallel()

	stub := newStub(t, []resourceRecord{
		{ID: "mx", Type: "MX", Host: "", Value: "mail.example.com"}, // apex MX
		{ID: "other", Type: "A", Host: "other", Value: "9.9.9.9"},
	})
	provider, client := providerForStub(t, stub)

	newIP := netip.MustParseAddr("1.1.1.1")
	_, err := provider.Update(context.Background(), client, newIP)
	require.NoError(t, err)

	assert.Equal(t, 1, stub.callCount("/apibatch/dnsAddRecord"))
	assert.Equal(t, 0, stub.callCount("/apibatch/dnsDeleteRecord"))

	hosts := []string{}
	for _, r := range stub.currentRecords() {
		hosts = append(hosts, r.Host+"="+r.Value)
	}
	sort.Strings(hosts)
	assert.Equal(t, []string{
		"=mail.example.com",
		"other=9.9.9.9",
		"vpn=1.1.1.1",
	}, hosts)
}
