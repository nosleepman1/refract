package report

import (
	"encoding/json"
	"fmt"

	"github.com/nosleepman1/refract/internal/diff"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri"`
	Version        string `json:"version"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

func renderSARIF(rep *diff.Report) ([]byte, error) {
	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		locName := f.Endpoint
		if f.Path != "" {
			locName += " " + f.Path
		}
		results = append(results, sarifResult{
			RuleID:  string(f.Kind),
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: f.Message},
			Locations: []sarifLocation{{
				LogicalLocations: []sarifLogicalLocation{{
					FullyQualifiedName: locName,
					Kind:               "endpoint",
				}},
			}},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "refract",
					InformationURI: "https://github.com/nosleepman1/refract",
					Version:        "1.0.0",
				},
			},
			Results: results,
		}},
	}
	raw, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sarif: %w", err)
	}
	return append(raw, '\n'), nil
}

func sarifLevel(sev diff.Severity) string {
	switch sev {
	case diff.SeverityBreaking:
		return "error"
	case diff.SeverityWarning:
		return "warning"
	default:
		return "note"
	}
}
