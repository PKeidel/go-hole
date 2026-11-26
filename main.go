package main

import (
	"context"
	"log"
	"time"
)

// epochPlusOneYear is used to detect a clock that has not been set yet (e.g. on
// a freshly booted device without RTC).
var epochPlusOneYear = time.Unix(60*60*24*365, 0)

func main() {
	// Wait (briefly) for the system clock to be set before starting, so that
	// TLS certificate validation and log timestamps work on devices without RTC.
	ctx, cancelCtx := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelCtx()
	_ = waitForClock(ctx)

	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.Printf("Starting Go-hole %s...\n", AppVersion)
	GetConfig().ReadConfig()
	//GetConfig().Print()
	initServer()
	initBlacklistRenewal()
	listenAndServe()
}

// waitForClock blocks until the system clock is past epoch+1 year or ctx is done.
func waitForClock(ctx context.Context) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if time.Now().After(epochPlusOneYear) {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func initServer() {
	initPrometheus()
	initLogging()
	GetUpstreamCache().Init()
	updateLocalRecords()
	updateBlacklistRecords()
	updateWhitelistRecords()
}
