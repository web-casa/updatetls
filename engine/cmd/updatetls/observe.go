package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/updatetls/updatetls/engine/pkg/probe"
)

func runObserveCmd(args []string) {
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	inputPath := fs.String("input", "", "Path to Tranco CSV file (rank,domain per line)")
	listID := fs.String("list-id", "", "Reproducible Tranco list ID (e.g. 66NX)")
	limit := fs.Int("limit", 1000, "Maximum number of domains to scan (1-10000)")
	concurrency := fs.Int("concurrency", 8, "Worker concurrency (1-32)")
	timeoutSec := fs.Int("timeout", 12, "Per-host timeout in seconds (3-60)")
	totalBudgetMin := fs.Int("total-budget", 45, "Global scan budget in minutes (1-240)")
	region := fs.String("region", "US-East (ColoCrossing)", "Scanner vantage point label")
	source := fs.String("source", "Tranco", "Source dataset label (e.g. Tranco or UpdateTLS China Curated 500)")
	probeTLCP := fs.Bool("probe-tlcp", false, "Also run bounded pure-Go GB/T 38636 TLCP 1.1 ServerHello wire probe on pinned IP")
	outPath := fs.String("out", "", "Output JSON path (atomic write; stdout if empty)")
	retryOnce := fs.Bool("retry", true, "Retry failed hosts once")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if strings.TrimSpace(*inputPath) == "" {
		fmt.Fprintln(os.Stderr, `{"error":"missing --input <tranco.csv>"}`)
		os.Exit(2)
	}
	if *limit < 1 || *limit > 10000 {
		fmt.Fprintln(os.Stderr, `{"error":"--limit must be between 1 and 10000"}`)
		os.Exit(2)
	}
	if *concurrency < 1 || *concurrency > 32 {
		fmt.Fprintln(os.Stderr, `{"error":"--concurrency must be between 1 and 32"}`)
		os.Exit(2)
	}
	if *timeoutSec < 3 || *timeoutSec > 60 {
		fmt.Fprintln(os.Stderr, `{"error":"--timeout must be between 3 and 60 seconds"}`)
		os.Exit(2)
	}
	if *totalBudgetMin < 1 || *totalBudgetMin > 240 {
		fmt.Fprintln(os.Stderr, `{"error":"--total-budget must be between 1 and 240 minutes"}`)
		os.Exit(2)
	}

	targets, err := readTrancoCSV(*inputPath, *limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "observe input error: %v\n", err)
		os.Exit(1)
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "observe input error: zero valid targets loaded")
		os.Exit(1)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sigCtx, time.Duration(*totalBudgetMin)*time.Minute)
	defer cancel()

	listURL := ""
	if strings.TrimSpace(*listID) != "" {
		listURL = fmt.Sprintf("https://tranco-list.eu/list/%s", strings.TrimSpace(*listID))
	}

	snap, err := probe.RunObservatoryBatch(ctx, targets, probe.ObserveOptions{
		Concurrency:    *concurrency,
		PerHostTimeout: time.Duration(*timeoutSec) * time.Second,
		ScannerRegion:  strings.TrimSpace(*region),
		SourceDataset:  strings.TrimSpace(*source),
		TrancoListID:   strings.TrimSpace(*listID),
		TrancoListURL:  listURL,
		RetryOnce:      *retryOnce,
		ProbeTLCP:      *probeTLCP,
		ProgressFn: func(done, total int) {
			if done%50 == 0 || done == total {
				fmt.Fprintf(os.Stderr, "[observe] progress: %d/%d\n", done, total)
			}
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "observe error: %v\n", err)
		os.Exit(1)
	}

	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal error: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')

	if strings.TrimSpace(*outPath) == "" {
		_, _ = os.Stdout.Write(raw)
		return
	}

	if err := writeFileAtomic(*outPath, raw); err != nil {
		fmt.Fprintf(os.Stderr, "write error: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "[observe] wrote %s (targets=%d evaluated=%d failed=%d)\n",
		*outPath, snap.Metadata.TargetCount, snap.Metadata.EvaluatedCount, snap.Metadata.FailedCount)
}

func readTrancoCSV(path string, limit int) ([]probe.ObservatoryTarget, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1 // Support 1-col (domain), 2-col (rank,domain), and 3-col (rank,domain,category)
	r.Comment = '#'
	r.TrimLeadingSpace = true

	var out []probe.ObservatoryTarget
	seen := make(map[string]bool)
	rowNo := 0
	for {
		if len(out) >= limit {
			break
		}
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("csv parse error near row %d: %w", rowNo+1, err)
		}
		rowNo++
		if len(rec) == 0 {
			continue
		}
		// Skip header row (e.g. rank,domain,category)
		if rowNo == 1 && strings.EqualFold(strings.TrimSpace(rec[0]), "rank") {
			continue
		}

		rank := len(out) + 1
		domain := ""
		category := ""
		switch len(rec) {
		case 1:
			domain = strings.TrimSpace(rec[0])
		default:
			if parsedRank, rErr := strconv.Atoi(strings.TrimSpace(rec[0])); rErr == nil && parsedRank > 0 {
				rank = parsedRank
			}
			domain = strings.TrimSpace(rec[1])
			if len(rec) >= 3 {
				category = strings.TrimSpace(rec[2])
			}
		}

		domain = strings.ToLower(strings.TrimSuffix(domain, "."))
		if domain == "" || !strings.Contains(domain, ".") || strings.ContainsAny(domain, " \t/,") || seen[domain] {
			continue
		}
		seen[domain] = true
		out = append(out, probe.ObservatoryTarget{
			Rank:     rank,
			Host:     domain,
			Category: category,
		})
	}
	return out, nil
}

func writeFileAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".updatetls-observe-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
