package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func testAddr() net.Addr {
	return &net.IPAddr{IP: net.ParseIP("127.0.0.1")}
}

func assertWhitelisted(t *testing.T, domain string, expected bool) {
	result := isWhitelisted(domain)
	checkTestBool(t, expected, result)
}

func assertBlacklisted(t *testing.T, domain string, expected bool) {
	result := isBlacklisted(domain)
	checkTestBool(t, expected, result)
}

func newTestHttpServer(body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
}

func getGaugeValue(g prometheus.Gauge) float64 {
	return testutil.ToFloat64(g)
}

func getGaugeValueForLabel(g *prometheus.GaugeVec, label string) float64 {
	return testutil.ToFloat64(g.WithLabelValues(label))
}

func getCounterValueForLabel(c *prometheus.CounterVec, label string) float64 {
	return testutil.ToFloat64(c.WithLabelValues(label))
}

func TestBlacklistSuccess(t *testing.T) {
	res, err := queryBlacklist(testAddr(), "googleads.g.doubleclick.net.", dns.TypeA)
	checkTestBool(t, true, err == nil)
	checkTestBool(t, false, res == nil)
	checkTestInt(t, 0, len(res))
}

func TestBlacklistNonExistent(t *testing.T) {
	res, err := queryBlacklist(testAddr(), "www.apple.com.", dns.TypeA)
	checkTestBool(t, false, err == nil)
	checkTestBool(t, true, res == nil)
}

func TestParseBlacklistLineHostsFormat(t *testing.T) {
	// blocklistproject format: "0.0.0.0 0-day.com"
	domain, ok := parseBlacklistLine("0.0.0.0 0-day.com")
	checkTestBool(t, true, ok)
	checkTestString(t, "0-day.com.", domain)

	domain, ok = parseBlacklistLine("0.0.0.0 0--foodwarez.da.ru")
	checkTestBool(t, true, ok)
	checkTestString(t, "0--foodwarez.da.ru.", domain)

	// 127.0.0.1 variant
	domain, ok = parseBlacklistLine("127.0.0.1 ads.example.com")
	checkTestBool(t, true, ok)
	checkTestString(t, "ads.example.com.", domain)

	// invalid: 0.0.0.0 0.0.0.0 must be rejected
	_, ok = parseBlacklistLine("0.0.0.0 0.0.0.0")
	checkTestBool(t, false, ok)

	// localhost entries must be skipped (no dot)
	_, ok = parseBlacklistLine("127.0.0.1 localhost")
	checkTestBool(t, false, ok)
}

func TestParseBlacklistLineDomainOnly(t *testing.T) {
	// alt-version/*-nl.txt format
	domain, ok := parseBlacklistLine("0-day.us")
	checkTestBool(t, true, ok)
	checkTestString(t, "0-day.us.", domain)
}

func TestParseBlacklistLineDnsmasq(t *testing.T) {
	domain, ok := parseBlacklistLine("server=/0-day.us/")
	checkTestBool(t, true, ok)
	checkTestString(t, "0-day.us.", domain)

	domain, ok = parseBlacklistLine("server=/example.com/1.2.3.4")
	checkTestBool(t, true, ok)
	checkTestString(t, "example.com.", domain)
}

func TestParseBlacklistLineAdGuard(t *testing.T) {
	domain, ok := parseBlacklistLine("||0-day.us^")
	checkTestBool(t, true, ok)
	checkTestString(t, "0-day.us.", domain)

	domain, ok = parseBlacklistLine("||example.com^$third-party")
	checkTestBool(t, true, ok)
	checkTestString(t, "example.com.", domain)

	// comments and exceptions must be skipped
	_, ok = parseBlacklistLine("! Title: Abuse Block List")
	checkTestBool(t, false, ok)
	_, ok = parseBlacklistLine("@@||example.com^")
	checkTestBool(t, false, ok)
	_, ok = parseBlacklistLine("# comment")
	checkTestBool(t, false, ok)
	_, ok = parseBlacklistLine("")
	checkTestBool(t, false, ok)
}

func TestProcessBlacklistSourceMultiFormat(t *testing.T) {
	data := "# comment\n" +
		"0.0.0.0 0-day.com\n" +
		"example.org\n" +
		"server=/dnsmasq.example.com/\n" +
		"||adguard.example.com^\n" +
		"! adguard comment\n" +
		"127.0.0.1 localhost\n" +
		"0.0.0.0 0.0.0.0\n"
	server := newTestHttpServer(data)
	defer server.Close()

	entries := make(map[string]map[string]struct{})
	count, err := processBlacklistSource(server.URL, entries)
	checkTestBool(t, true, err == nil)
	checkTestInt(t, 4, count)
	checkTestBool(t, true, entries["0-day.com."] != nil)
	checkTestBool(t, true, entries["example.org."] != nil)
	checkTestBool(t, true, entries["dnsmasq.example.com."] != nil)
	checkTestBool(t, true, entries["adguard.example.com."] != nil)
}

func TestBlacklistPerSourceTrackingAndMetrics(t *testing.T) {
	s1 := newTestHttpServer("0.0.0.0 shared.example.com\n0.0.0.0 only-a.example.com\n")
	defer s1.Close()
	s2 := newTestHttpServer("0.0.0.0 shared.example.com\n||only-b.example.com^\n")
	defer s2.Close()

	// Preserve original config and DB and restore afterwards so other
	// network-dependent tests (TestBlacklistSuccess, ...) keep working.
	origSources := GetConfig().BlacklistSources
	blacklistMu.RLock()
	origEntries := blacklistEntries
	origCounts := blacklistSourceCounts
	blacklistMu.RUnlock()
	defer func() {
		GetConfig().BlacklistSources = origSources
		blacklistMu.Lock()
		blacklistEntries = origEntries
		blacklistSourceCounts = origCounts
		blacklistMu.Unlock()
		promGaugeBlacklistTotalEntries.Set(float64(len(origEntries)))
	}()
	GetConfig().BlacklistSources = []string{s1.URL, s2.URL}

	updateBlacklistRecords()

	checkTestBool(t, true, isBlacklisted("shared.example.com."))
	checkTestBool(t, true, isBlacklisted("only-a.example.com."))
	checkTestBool(t, true, isBlacklisted("only-b.example.com."))
	checkTestBool(t, false, isBlacklisted("notlisted.example.com."))

	sources := getBlacklistSources("shared.example.com.")
	checkTestInt(t, 2, len(sources))

	counts := getBlacklistSourceCounts()
	checkTestInt(t, 2, counts[s1.URL])
	checkTestInt(t, 2, counts[s2.URL])

	// Metrics must be set (grafana dashboard visualizes these).
	v := getGaugeValue(promGaugeBlacklistTotalEntries)
	checkTestBool(t, true, v == 3)
	v = getGaugeValueForLabel(promGaugeBlacklistEntries, s1.URL)
	checkTestBool(t, true, v == 2)

	// A blocked query must increment per-source hit counters.
	hitsBefore := getCounterValueForLabel(promCounterBlacklistHits, s1.URL)
	_, err := queryBlacklist(testAddr(), "only-a.example.com.", dns.TypeA)
	checkTestBool(t, true, err == nil)
	hitsAfter := getCounterValueForLabel(promCounterBlacklistHits, s1.URL)
	checkTestBool(t, true, hitsAfter > hitsBefore)
}

func TestUpdateBlacklistRecordsKeepsEntriesOnSourceFailure(t *testing.T) {
	good := newTestHttpServer("0.0.0.0 fresh.example.com\n")
	defer good.Close()

	// A server that was reachable during a previous update but is gone now.
	gone := newTestHttpServer("")
	goneURL := gone.URL
	gone.Close()

	origSources := GetConfig().BlacklistSources
	blacklistMu.RLock()
	origEntries := blacklistEntries
	origCounts := blacklistSourceCounts
	blacklistMu.RUnlock()
	defer func() {
		GetConfig().BlacklistSources = origSources
		blacklistMu.Lock()
		blacklistEntries = origEntries
		blacklistSourceCounts = origCounts
		blacklistMu.Unlock()
		promGaugeBlacklistTotalEntries.Set(float64(len(origEntries)))
	}()

	// Simulate the state after a successful previous update.
	blacklistMu.Lock()
	blacklistEntries = map[string]map[string]struct{}{
		"stale.example.com.": {goneURL: {}},
	}
	blacklistSourceCounts = map[string]int{goneURL: 1}
	blacklistMu.Unlock()
	GetConfig().BlacklistSources = []string{good.URL, goneURL}

	updateBlacklistRecords()

	// The reachable source is refreshed ...
	checkTestBool(t, true, isBlacklisted("fresh.example.com."))
	// ... while the failed source keeps its previously loaded domains.
	checkTestBool(t, true, isBlacklisted("stale.example.com."))

	counts := getBlacklistSourceCounts()
	checkTestInt(t, 1, counts[good.URL])
	checkTestInt(t, 1, counts[goneURL])
}

func TestParseBlacklistLineWildcard(t *testing.T) {
	domain, ok := parseBlacklistLine("0.0.0.0 *.example.com")
	checkTestBool(t, true, ok)
	checkTestString(t, "*.example.com.", domain)

	// A wildcard may only be a leading "*." prefix.
	_, ok = parseBlacklistLine("0.0.0.0 sub*.example.com")
	checkTestBool(t, false, ok)
}

func TestWildcardWhitelisted(t *testing.T) {
	whitelistMu.Lock()
	originalWhitelist := whitelistRecords
	whitelistRecords = map[string]struct{}{"*.google.com.": {}}
	whitelistMu.Unlock()
	defer func() {
		whitelistMu.Lock()
		whitelistRecords = originalWhitelist
		whitelistMu.Unlock()
	}()

	assertWhitelisted(t, "mail.google.com.", true)
	assertWhitelisted(t, "google.com.", true)
	assertWhitelisted(t, "deep.deep.google.com.", true)
	assertWhitelisted(t, "google.org.", false)
}

func TestWildcardBlacklisted(t *testing.T) {
	originalConfig := ConfigInstance
	ConfigInstance = &Config{BlacklistEverything: false}
	defer func() { ConfigInstance = originalConfig }()

	blacklistMu.Lock()
	originalBlacklist := blacklistEntries
	blacklistEntries = map[string]map[string]struct{}{
		"*.bad-domain.com.": {"test": {}},
	}
	blacklistMu.Unlock()
	defer func() {
		blacklistMu.Lock()
		blacklistEntries = originalBlacklist
		blacklistMu.Unlock()
	}()

	assertBlacklisted(t, "bad-domain.com.", true)
	assertBlacklisted(t, "under.bad-domain.com.", true)
	assertBlacklisted(t, "under.deep.bad-domain.com.", true)
	assertBlacklisted(t, "bing.com.", false)
}

func TestBlacklistEverything(t *testing.T) {
	originalConfig := ConfigInstance
	ConfigInstance = &Config{BlacklistEverything: true}
	defer func() { ConfigInstance = originalConfig }()

	assertBlacklisted(t, "anything.example.com.", true)
}

func TestUpdateWhitelistRecordsWildcard(t *testing.T) {
	originalConfig := ConfigInstance
	ConfigInstance = &Config{Whitelist: []string{"*.google.com", "iadsdk.apple.com"}}
	defer func() { ConfigInstance = originalConfig }()

	originalWhitelist := whitelistRecords
	defer func() {
		whitelistMu.Lock()
		whitelistRecords = originalWhitelist
		whitelistMu.Unlock()
	}()

	updateWhitelistRecords()

	assertWhitelisted(t, "google.com.", true)
	assertWhitelisted(t, "mail.google.com.", true)
	assertWhitelisted(t, "iadsdk.apple.com.", true)
	assertWhitelisted(t, "apple.com.", false)
}

func TestQueryBlacklistEverything(t *testing.T) {
	originalConfig := ConfigInstance
	ConfigInstance = &Config{
		BlacklistEverything: true,
		Whitelist:           []string{"allowed.example.com"},
	}
	defer func() { ConfigInstance = originalConfig }()

	originalWhitelist := whitelistRecords
	defer func() {
		whitelistMu.Lock()
		whitelistRecords = originalWhitelist
		whitelistMu.Unlock()
	}()
	updateWhitelistRecords()

	// Every non-whitelisted name is blocked.
	res, err := queryBlacklist(testAddr(), "anything.example.com.", dns.TypeA)
	checkTestBool(t, true, err == nil)
	checkTestInt(t, 0, len(res))

	// Whitelisted names are not blocked and resolve upstream instead.
	_, err = queryBlacklist(testAddr(), "allowed.example.com.", dns.TypeA)
	checkTestBool(t, false, err == nil)
}
