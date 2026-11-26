package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var (
	blacklistMu           sync.RWMutex
	blacklistEntries      = make(map[string]map[string]struct{})
	blacklistSourceCounts = make(map[string]int)
	whitelistMu           sync.RWMutex
	whitelistRecords      = make(map[string]struct{})
	httpClient            = &http.Client{Timeout: 30 * time.Second}
	splitWhitespace       = regexp.MustCompile(`\s+`)
	validDomainChars      = regexp.MustCompile(`^[a-z0-9._-]+$`)
	dnsmasqPrefix         = []string{"server=/", "address=/"}
)

func queryBlacklist(source net.Addr, name string, qtype uint16) ([]dns.RR, error) {
	if isWhitelisted(name) {
		return nil, errors.New("record is whitelisted, not checking against blacklist database")
	}
	if GetConfig().BlacklistEverything {
		promCounterBlacklistHits.WithLabelValues("blacklistEverything").Inc()
		return []dns.RR{}, nil
	}
	sources := getBlacklistSources(name)
	if len(sources) == 0 {
		return nil, errors.New("record not found in blacklist database")
	}
	for _, s := range sources {
		promCounterBlacklistHits.WithLabelValues(s).Inc()
	}
	return []dns.RR{}, nil
}

func isBlacklisted(name string) bool {
	if GetConfig().BlacklistEverything {
		return true
	}
	blacklistMu.RLock()
	defer blacklistMu.RUnlock()
	if _, ok := blacklistEntries[name]; ok {
		return true
	}
	for _, patt := range wildcardPatterns(name) {
		if _, ok := blacklistEntries[patt]; ok {
			return true
		}
	}
	return false
}

// wildcardPatterns returns the wildcard keys that can match name, ordered from
// the most specific ("*.sub.example.com.") to the least specific ("*.com.").
// A pattern "*.example.com" matches "example.com" and all its subdomains.
func wildcardPatterns(name string) []string {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return nil
	}
	labels := strings.Split(trimmed, ".")
	res := make([]string, 0, len(labels))
	for i := 0; i < len(labels); i++ {
		res = append(res, "*."+strings.Join(labels[i:], ".")+".")
	}
	return res
}

// getBlacklistSources returns the list of configured sources containing the given FQDN.
func getBlacklistSources(name string) []string {
	blacklistMu.RLock()
	defer blacklistMu.RUnlock()

	res := make([]string, 0)
	seen := make(map[string]struct{})
	collect := func(set map[string]struct{}) {
		for s := range set {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			res = append(res, s)
		}
	}

	if set, ok := blacklistEntries[name]; ok {
		collect(set)
	}
	for _, patt := range wildcardPatterns(name) {
		if set, ok := blacklistEntries[patt]; ok {
			collect(set)
		}
	}
	return res
}

// getBlacklistSourceCounts returns a copy of per-source entry counts (for tests / debugging).
func getBlacklistSourceCounts() map[string]int {
	blacklistMu.RLock()
	defer blacklistMu.RUnlock()
	res := make(map[string]int, len(blacklistSourceCounts))
	for k, v := range blacklistSourceCounts {
		res[k] = v
	}
	return res
}

func isWhitelisted(name string) bool {
	whitelistMu.RLock()
	defer whitelistMu.RUnlock()
	if _, ok := whitelistRecords[name]; ok {
		return true
	}
	for _, patt := range wildcardPatterns(name) {
		if _, ok := whitelistRecords[patt]; ok {
			return true
		}
	}
	return false
}

func updateBlacklistRecords() {
	log.Println("Updating blacklist database...")

	blacklistMu.RLock()
	prevEntries := blacklistEntries
	blacklistMu.RUnlock()

	newEntries := make(map[string]map[string]struct{})
	newCounts := make(map[string]int)
	for _, url := range GetConfig().BlacklistSources {
		count, err := processBlacklistSource(url, newEntries)
		if err != nil {
			log.Printf("Failed to update blacklist source %s: %s\n", url, err.Error())
			promCounterBlacklistUpdateErrors.WithLabelValues(url).Inc()
			// Keep the previous entries of this source so a transient fetch
			// failure does not unblock every domain the list contained. The
			// last-update gauge is intentionally left untouched so Grafana
			// can still spot stale lists.
			newCounts[url] = retainSourceEntries(url, prevEntries, newEntries)
			log.Printf("Blacklist source %s: kept %d records from previous update\n", url, newCounts[url])
			continue
		}
		newCounts[url] = count
		promGaugeBlacklistEntries.WithLabelValues(url).Set(float64(count))
		promGaugeBlacklistLastUpdate.WithLabelValues(url).Set(float64(time.Now().Unix()))
		log.Printf("Blacklist source %s: %d records\n", url, count)
	}
	blacklistMu.Lock()
	blacklistEntries = newEntries
	blacklistSourceCounts = newCounts
	total := len(newEntries)
	blacklistMu.Unlock()
	promGaugeBlacklistTotalEntries.Set(float64(total))
	log.Printf("Blacklist database updated, %d unique records from %d sources\n", total, len(newCounts))
}

// retainSourceEntries copies the domains previously blocked by url into
// newEntries and returns how many domains were kept.
func retainSourceEntries(url string, prevEntries, newEntries map[string]map[string]struct{}) int {
	kept := 0
	for domain, sources := range prevEntries {
		if _, ok := sources[url]; !ok {
			continue
		}
		set, ok := newEntries[domain]
		if !ok {
			set = make(map[string]struct{})
			newEntries[domain] = set
		}
		set[url] = struct{}{}
		kept++
	}
	return kept
}

func initBlacklistRenewal() {
	if GetConfig().BlacklistRenewal < 1 {
		return
	}
	ticker := time.NewTicker(time.Minute * time.Duration(GetConfig().BlacklistRenewal))
	go func() {
		for {
			<-ticker.C
			updateBlacklistRecords()
		}
	}()
}

func updateWhitelistRecords() {
	log.Println("Updating whitelist database...")
	records := make(map[string]struct{})
	for _, name := range GetConfig().Whitelist {
		n, ok := normalizeBlacklistDomain(name)
		if !ok {
			log.Printf("Ignoring invalid whitelist entry %q\n", name)
			continue
		}
		records[n] = struct{}{}
	}
	whitelistMu.Lock()
	whitelistRecords = records
	whitelistMu.Unlock()
}

func processBlacklistSource(url string, entries map[string]map[string]struct{}) (int, error) {
	data, err := getUrlData(url)
	if err != nil {
		return 0, err
	}
	count := 0
	reader := bytes.NewReader(data)
	fileScanner := bufio.NewScanner(reader)
	// Allow very large lines / files (blocklistproject abuse.txt is several MB).
	fileScanner.Buffer(make([]byte, 64*1024), 1024*1024)
	fileScanner.Split(bufio.ScanLines)
	for fileScanner.Scan() {
		domain, ok := parseBlacklistLine(fileScanner.Text())
		if !ok {
			continue
		}
		set, exists := entries[domain]
		if !exists {
			set = make(map[string]struct{})
			entries[domain] = set
		}
		if _, already := set[url]; !already {
			set[url] = struct{}{}
			count++
		} else {
			// Domain already counted for this source (duplicate line within same file).
			continue
		}
	}
	if err := fileScanner.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

// parseBlacklistLine supports:
//   - hosts format: "0.0.0.0 example.com" (any IP as first column, e.g. blocklistproject Lists/abuse.txt)
//   - domain-only format: "example.com" (alt-version/*-nl.txt)
//   - dnsmasq format: "server=/example.com/" (dnsmasq-version/*-dnsmasq.txt)
//   - adguard format: "||example.com^" (adguard/*-ags.txt)
//   - comments starting with '#' (hosts), '!' (adguard) and empty lines are skipped.
func parseBlacklistLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	if line[0] == '#' || line[0] == '!' || line[0] == ';' {
		return "", false
	}
	// AdGuard exception rules must never block.
	if strings.HasPrefix(line, "@@") {
		return "", false
	}
	lower := strings.ToLower(line)

	// dnsmasq / address format: server=/example.com/ or server=/example.com/1.2.3.4
	for _, prefix := range dnsmasqPrefix {
		if strings.HasPrefix(lower, prefix) {
			rest := lower[len(prefix):]
			// rest is "example.com/" or "example.com/1.2.3.4"
			parts := strings.SplitN(rest, "/", 2)
			if len(parts) == 0 {
				return "", false
			}
			return normalizeBlacklistDomain(parts[0])
		}
	}

	// AdGuard format: ||example.com^... (also single |, trailing ^, $ options)
	if strings.HasPrefix(lower, "||") {
		rest := lower[2:]
		if idx := strings.IndexAny(rest, "^$/,# \t"); idx >= 0 {
			rest = rest[:idx]
		}
		return normalizeBlacklistDomain(rest)
	}
	if strings.HasPrefix(lower, "|") {
		rest := strings.Trim(lower, "|")
		if idx := strings.IndexAny(rest, "^$/,# \t"); idx >= 0 {
			rest = rest[:idx]
		}
		return normalizeBlacklistDomain(rest)
	}

	// hosts format or plain domain: split on whitespace.
	// "0.0.0.0 0-day.com" => ["0.0.0.0", "0-day.com"]
	split := splitWhitespace.Split(line, -1)
	if len(split) == 0 {
		return "", false
	}
	if len(split) >= 2 {
		if net.ParseIP(split[0]) != nil {
			// hosts entry: take the hostname column, ignore any trailing inline comment.
			return normalizeBlacklistDomain(split[1])
		}
		// Two columns without a leading IP are not valid (e.g. malformed lines).
		return "", false
	}
	return normalizeBlacklistDomain(split[0])
}

// normalizeBlacklistDomain lowercases, validates and returns a FQDN key. A
// leading "*." wildcard is preserved so it matches subdomains at query time.
func normalizeBlacklistDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	wildcard := false
	if strings.HasPrefix(d, "*.") {
		wildcard = true
		d = strings.TrimPrefix(d, "*.")
	}
	d = strings.TrimSpace(d)
	if d == "" {
		return "", false
	}
	// Strip inline comment remnants.
	if idx := strings.IndexAny(d, " \t#"); idx >= 0 {
		return "", false
	}
	// Only a single leading wildcard is allowed.
	if strings.Contains(d, "*") {
		return "", false
	}
	// Never block IPs or single-label names like localhost, local, broadcasthost.
	if net.ParseIP(d) != nil {
		return "", false
	}
	if !strings.Contains(d, ".") {
		return "", false
	}
	if !validDomainChars.MatchString(d) {
		return "", false
	}
	if strings.HasPrefix(d, ".") || strings.HasPrefix(d, "-") || strings.HasSuffix(d, "-") {
		return "", false
	}
	if strings.Contains(d, "..") {
		return "", false
	}
	if wildcard {
		return "*." + d + ".", true
	}
	return d + ".", true
}

func getUrlData(url string) ([]byte, error) {
	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("received invalid http response code " + strconv.Itoa(resp.StatusCode) + "for url " + url)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return data, nil
}
