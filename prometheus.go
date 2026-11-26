package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const defaultMetricsPort = 2112

// scrapeConfigDir is where VictoriaMetrics/ Prometheus auto-discovery configs
// are written (gokrazy). It can be overridden for other environments.
var scrapeConfigDir = "/perm/vm/scrape_configs"

var (
	buckets = []float64{0.001, 0.01, 0.1}

	promCounterTotalDnsRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_requests_total",
		Help: "The total number of incoming requests",
	}, []string{"ipaddress"})
	// The queried name is intentionally not a label: it is unbounded and would
	// create a new time series for every distinct domain ever queried.
	promCounterTotalDnsQuestions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_requested_questions",
		Help: "The total number of questions (1 request can have multiple questions)",
	}, []string{"ipaddress", "qtype"})
	promHistDnsLookupTime = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "dns_time_to_lookup",
		Help:    "The time in sec the lookups have taken",
		Buckets: buckets,
	}, []string{"lookup", "qtype", "error"})
	promHistDnsTotalTime = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "dns_time_to_respond",
		Help:    "The time in sec to send the response to the client",
		Buckets: buckets,
	}, []string{"ipaddress"})
	promCounterTotalResolvedBy = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_resolved_by_total",
		Help: "The total number of queries grouped by how they were answered",
	}, []string{"ipaddress", "type", "resolvedby"})

	promCounterTotalUsageStats = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_usage_stats_total",
		Help: "Gives some insights which features are used how often",
	}, []string{"ipaddress", "category", "description"})
	promCounterTotalCacheStats = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_cache_stats_total",
		Help: "Gives some insights for cache hits/misses",
	}, []string{"ipaddress", "cache", "status"})

	promGaugeBlacklistEntries = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "dns_blacklist_entries",
		Help: "Number of domains currently held in each blacklist source",
	}, []string{"source"})
	promGaugeBlacklistTotalEntries = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "dns_blacklist_total_entries",
		Help: "Total number of unique domains across all blacklist sources",
	})
	promGaugeBlacklistLastUpdate = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "dns_blacklist_last_update_timestamp",
		Help: "Unix timestamp of the last successful update per blacklist source",
	}, []string{"source"})
	promCounterBlacklistHits = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_blacklist_hits_total",
		Help: "Total number of blocked queries per blacklist source",
	}, []string{"source"})
	promCounterBlacklistUpdateErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "dns_blacklist_update_errors_total",
		Help: "Total number of failed blacklist update attempts per source",
	}, []string{"source"})
)

func getMetricsPort() int {
	if GetConfig().MetricsPort > 0 {
		return GetConfig().MetricsPort
	}
	return defaultMetricsPort
}

func initPrometheus() {
	port := getMetricsPort()

	go func() {
		// Optional: publish a scrape target config so VictoriaMetrics can pick
		// this instance up automatically (only works on gokrazy-like setups).
		writeScrapeConfig("go-hole", port)

		http.Handle("/metrics", promhttp.Handler())
		if err := http.ListenAndServe(fmt.Sprintf(":%d", port), nil); err != nil {
			log.Printf("prometheus metrics server stopped: %s", err.Error())
		}
	}()
}

// writeScrapeConfig writes a VictoriaMetrics scrape config for this service.
// It logs and returns on systems where the scrape config directory is not
// writable, so metrics still work without auto-discovery.
func writeScrapeConfig(serviceName string, port int) {
	filePath := filepath.Join(scrapeConfigDir, serviceName+".yaml")
	content := fmt.Sprintf("- targets: ['127.0.0.1:%d']\n  labels:\n    job: %s\n", port, serviceName)
	if err := os.WriteFile(filePath, []byte(content), 0o644); err != nil {
		log.Printf("could not write scrape config %s: %s", filePath, err.Error())
		return
	}
	log.Printf("created scrape config %s", filePath)
}
