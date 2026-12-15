package report

import (
	"encoding/xml"
	"fmt"

	"github.com/nosleepman1/refract/internal/diff"
)

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Cases    []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

func renderJUnit(rep *diff.Report) ([]byte, error) {
	findingsByEndpoint := make(map[string][]diff.Finding)
	for _, f := range rep.Findings {
		findingsByEndpoint[f.Endpoint] = append(findingsByEndpoint[f.Endpoint], f)
	}

	var cases []junitTestCase
	failures := 0

	if len(rep.EndpointStats) > 0 {
		for _, es := range rep.EndpointStats {
			tc := junitTestCase{
				Name:      es.Endpoint,
				ClassName: "refract.contract",
			}
			var breakingMsgs []string
			for _, f := range findingsByEndpoint[es.Endpoint] {
				if f.Severity == diff.SeverityBreaking {
					breakingMsgs = append(breakingMsgs, fmt.Sprintf("[%s] %s: %s", f.Kind, f.Path, f.Message))
				}
			}
			if len(breakingMsgs) > 0 {
				failures++
				tc.Failure = &junitFailure{
					Message: fmt.Sprintf("%d breaking contract change(s)", len(breakingMsgs)),
					Type:    "ContractViolation",
					Body:    joinLines(breakingMsgs),
				}
			}
			cases = append(cases, tc)
		}
	} else {
		for _, f := range rep.Findings {
			tc := junitTestCase{
				Name:      f.Endpoint + " " + f.Path,
				ClassName: string(f.Kind),
			}
			if f.Severity == diff.SeverityBreaking {
				failures++
				tc.Failure = &junitFailure{
					Message: f.Message,
					Type:    string(f.Kind),
					Body:    f.Message,
				}
			}
			cases = append(cases, tc)
		}
		if len(cases) == 0 {
			cases = append(cases, junitTestCase{
				Name:      "contract-verification",
				ClassName: "refract.contract",
			})
		}
	}

	suites := junitTestSuites{
		Tests:    len(cases),
		Failures: failures,
		Suites: []junitTestSuite{{
			Name:     "refract",
			Tests:    len(cases),
			Failures: failures,
			Cases:    cases,
		}},
	}
	raw, err := xml.MarshalIndent(suites, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal junit xml: %w", err)
	}
	return append([]byte(xml.Header), append(raw, '\n')...), nil
}

func joinLines(lines []string) string {
	out := ""
	for i, l := range lines {
		if i > 0 {
			out += "\n"
		}
		out += l
	}
	return out
}
