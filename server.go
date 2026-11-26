package main

import (
	"log"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func parseQuery(source net.Addr, m *dns.Msg) {
	sourceStr := getBestSourceString(source)

	promCounterTotalUsageStats.WithLabelValues(sourceStr, "query", "questions").Add(float64(len(m.Question)))

	for _, q := range m.Question {
		name := strings.ToLower(q.Name)
		promCounterTotalDnsQuestions.WithLabelValues(sourceStr, getQueryTypeText(q.Qtype)).Inc()
		res, errCode := processDnsQuery(name, q.Qtype, source)
		m.Answer = append(m.Answer, res...)
		m.Rcode = errCode
	}

	promCounterTotalUsageStats.WithLabelValues(sourceStr, "query", "answers").Add(float64(len(m.Answer)))
}

func observeLookup(lookup string, fn func(source net.Addr, name string, qtype uint16) ([]dns.RR, error), source net.Addr, name string, qtype uint16) ([]dns.RR, error) {
	start := time.Now()
	arr, err := fn(source, name, qtype)
	elapsed := time.Since(start)

	errStr := ""
	if err != nil {
		errStr = err.Error()
	}

	promHistDnsLookupTime.WithLabelValues(lookup, getQueryTypeText(qtype), errStr).Observe(elapsed.Seconds())

	return arr, err
}

func processDnsQuery(name string, qtype uint16, source net.Addr) ([]dns.RR, int) {
	sourceStr := getBestSourceString(source)
	qtypeStr := getQueryTypeText(qtype)

	arr, err := observeLookup("local", queryLocal, source, name, qtype)
	if err == nil {
		promCounterTotalResolvedBy.WithLabelValues(sourceStr, qtypeStr, "local").Inc()
		logQueryResult(source, name, qtype, "resolved as local address")
		return arr, dns.RcodeSuccess
	}

	arr, err = observeLookup("blacklist", queryBlacklist, source, name, qtype)
	if err == nil {
		promCounterTotalResolvedBy.WithLabelValues(sourceStr, qtypeStr, "blacklist").Inc()
		logQueryResult(source, name, qtype, "resolved as blacklisted name")
		return arr, dns.RcodeNameError
	}

	arr, err = observeLookup("upstream", queryUpstream, source, name, qtype)
	if err == nil {
		logQueryResult(source, name, qtype, "resolved via upstream")
		return arr, dns.RcodeSuccess
	}

	promCounterTotalResolvedBy.WithLabelValues(sourceStr, qtypeStr, "not-resolved").Inc()

	logQueryResult(source, name, qtype, "did not resolve")
	return []dns.RR{}, dns.RcodeNameError
}

func getBestSourceString(addr net.Addr) string {
	source := addr.String()
	switch addr := addr.(type) {
	case *net.TCPAddr:
		source = addr.IP.String()
	case *net.UDPAddr:
		source = addr.IP.String()
	}
	return source
}

func handleDnsRequest(w dns.ResponseWriter, r *dns.Msg) {
	source := getBestSourceString(w.RemoteAddr())

	defer trackTiming(source)()

	m := new(dns.Msg)
	m.SetReply(r)
	m.Compress = false

	promCounterTotalDnsRequests.WithLabelValues(source).Inc()

	switch r.Opcode {
	case dns.OpcodeQuery:
		parseQuery(w.RemoteAddr(), m)
	}

	w.WriteMsg(m)
	w.Close()
}

func trackTiming(source string) func() {
	start := time.Now()

	return func() {
		promHistDnsTotalTime.WithLabelValues(source).Observe(time.Since(start).Seconds())
	}
}

func listenAndServe() {
	dns.HandleFunc(".", handleDnsRequest)

	server := &dns.Server{
		Addr: GetConfig().ListenAddr,
		Net:  "udp",
	}
	log.Printf("Starting at %s\n", GetConfig().ListenAddr)
	err := server.ListenAndServe()
	defer server.Shutdown()
	if err != nil {
		log.Fatalf("Failed to start server: %s\n ", err.Error())
	}
}
