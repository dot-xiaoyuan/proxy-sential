package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"proxy-sentinel/internal/airportreplay"
	"proxy-sentinel/internal/proxyprotocol"
)

func runAirportReplay(args []string) error {
	fs := flag.NewFlagSet("airport-replay", flag.ContinueOnError)
	inputPath := fs.String("input", "", "normalized JSONL input path, or - for stdin")
	catalogPath := fs.String("catalog", "", "versioned local provider catalog JSON")
	truthPath := fs.String("truth", "", "optional independent truth JSON for validation")
	producerPath := fs.String("proxy-protocol-config", "", "optional trusted proxy producer registration")
	outputPath := fs.String("output", "-", "new report file, or - for stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inputPath == "" || *catalogPath == "" || fs.NArg() != 0 {
		return fmt.Errorf("usage: proxy-sentinel airport-replay --input events.jsonl --catalog catalog.json [--truth truth.json] [--proxy-protocol-config producers.json] [--output report.json]")
	}
	catalogFile, err := os.Open(*catalogPath)
	if err != nil {
		return fmt.Errorf("open provider catalog: %w", err)
	}
	defer catalogFile.Close()
	catalog, err := airportreplay.LoadCatalog(catalogFile)
	if err != nil {
		return err
	}
	producerConfig, err := proxyprotocol.Load(*producerPath)
	if err != nil {
		return fmt.Errorf("load proxy protocol config: %w", err)
	}
	input, closeInput, err := openInput(*inputPath)
	if err != nil {
		return err
	}
	defer closeInput()
	report, err := airportreplay.Analyze(input, catalog, producerConfig)
	if err != nil {
		return err
	}
	if *truthPath != "" {
		truthFile, err := os.Open(*truthPath)
		if err != nil {
			return fmt.Errorf("open replay truth: %w", err)
		}
		defer truthFile.Close()
		truth, err := airportreplay.LoadTruth(truthFile)
		if err != nil {
			return err
		}
		validation := airportreplay.Validate(report, truth)
		report.Validation = &validation
	}
	if *outputPath == "-" {
		return writeJSON(os.Stdout, report)
	}
	output, err := os.OpenFile(*outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create replay report: %w", err)
	}
	writeErr := writeJSON(output, report)
	closeErr := output.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		_ = os.Remove(*outputPath)
		return err
	}
	return nil
}
