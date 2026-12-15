package diff

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/tape"
)

// CompareTapes performs a semantic, structural, and latency comparison between
// a baseline tape and a candidate tape.
func CompareTapes(base, cand *tape.Tape, opts Options) (*Report, error) {
	if base == nil || cand == nil {
		return nil, fmt.Errorf("compare tapes: baseline and candidate must be non-nil")
	}

	clusterer := schema.NewPathClusterer(3)
	for _, ex := range base.Exchanges {
		clusterer.Add(ex.Request.Path)
	}
	for _, ex := range cand.Exchanges {
		clusterer.Add(ex.Request.Path)
	}

	baseGroups := groupByEndpoint(clusterer, base.Exchanges)
	candGroups := groupByEndpoint(clusterer, cand.Exchanges)

	endpointSet := make(map[string]struct{}, len(baseGroups)+len(candGroups))
	for k := range baseGroups {
		endpointSet[k] = struct{}{}
	}
	for k := range candGroups {
		endpointSet[k] = struct{}{}
	}
	endpoints := make([]string, 0, len(endpointSet))
	for k := range endpointSet {
		endpoints = append(endpoints, k)
	}
	sort.Strings(endpoints)

	rep := &Report{
		GeneratedAt: time.Now().UTC(),
	}

	for _, ep := range endpoints {
		bExs := baseGroups[ep]
		cExs := candGroups[ep]
		bStats := tape.ComputeLatencyStats(bExs)
		cStats := tape.ComputeLatencyStats(cExs)

		var epFindings []Finding
		switch {
		case len(bExs) > 0 && len(cExs) == 0:
			epFindings = append(epFindings, Finding{
				Severity:  SeverityBreaking,
				Kind:      KindEndpointRemoved,
				Endpoint:  ep,
				Baseline:  fmt.Sprintf("%d call(s)", len(bExs)),
				Candidate: "0 calls",
				Message:   fmt.Sprintf("endpoint %s present in baseline but missing in candidate", ep),
			})
		case len(bExs) == 0 && len(cExs) > 0:
			epFindings = append(epFindings, Finding{
				Severity:  SeverityInfo,
				Kind:      KindEndpointAdded,
				Endpoint:  ep,
				Baseline:  "0 calls",
				Candidate: fmt.Sprintf("%d call(s)", len(cExs)),
				Message:   fmt.Sprintf("new endpoint %s observed in candidate", ep),
			})
		default:
			epFindings = append(epFindings, compareEndpointSamples(ep, bExs, cExs, opts)...)
			if latFinding := CompareLatency(ep, bStats, cStats, opts); latFinding != nil {
				epFindings = append(epFindings, *latFinding)
			}
		}

		rep.Findings = append(rep.Findings, epFindings...)
		ec := EndpointComparison{
			Endpoint:         ep,
			BaselineSamples:  len(bExs),
			CandidateSamples: len(cExs),
			BaselineP95Ms:    bStats.P95Ms,
			CandidateP95Ms:   cStats.P95Ms,
		}
		for _, f := range epFindings {
			switch f.Severity {
			case SeverityBreaking:
				ec.BreakingCount++
			case SeverityWarning:
				ec.WarningCount++
			case SeverityInfo:
				ec.InfoCount++
			}
		}
		rep.EndpointStats = append(rep.EndpointStats, ec)
	}

	rep.Summary = summarizeReport(rep.Findings, len(endpoints))
	return rep, nil
}

// CompareExchanges diffs a single baseline exchange against a live or candidate
// exchange, returning all contract, status, header, and JSON findings.
func CompareExchanges(endpoint string, base, cand tape.Exchange, opts Options) []Finding {
	var findings []Finding

	if f := compareStatusCodes(endpoint, base.Response.Status, cand.Response.Status); f != nil {
		findings = append(findings, *f)
	}

	for _, hdr := range opts.CompareHeaders {
		bv := tape.FirstHeader(base.Response.Headers, hdr)
		cv := tape.FirstHeader(cand.Response.Headers, hdr)
		if bv != cv {
			findings = append(findings, Finding{
				Severity:  SeverityWarning,
				Kind:      KindHeaderChanged,
				Endpoint:  endpoint,
				Path:      "header:" + hdr,
				Baseline:  bv,
				Candidate: cv,
				Message:   fmt.Sprintf("response header %s changed: %q -> %q", hdr, bv, cv),
			})
		}
	}

	baseBody, errB := tape.DecodeBody(base.Response.Body, base.Response.BodyEncoding)
	candBody, errC := tape.DecodeBody(cand.Response.Body, cand.Response.BodyEncoding)
	if errB == nil && errC == nil {
		if jsonFindings, err := CompareJSON(endpoint, baseBody, candBody, opts); err == nil {
			findings = append(findings, jsonFindings...)
		} else if string(baseBody) != string(candBody) {
			findings = append(findings, Finding{
				Severity:  SeverityWarning,
				Kind:      KindValueDrift,
				Endpoint:  endpoint,
				Path:      "$",
				Baseline:  fmt.Sprintf("%d bytes", len(baseBody)),
				Candidate: fmt.Sprintf("%d bytes", len(candBody)),
				Message:   "non-JSON response body changed",
			})
		}
	}
	return findings
}

func compareEndpointSamples(endpoint string, bExs, cExs []tape.Exchange, opts Options) []Finding {
	if len(bExs) == len(cExs) {
		var all []Finding
		for i := range bExs {
			all = append(all, CompareExchanges(endpoint, bExs[i], cExs[i], opts)...)
		}
		return deduplicateFindings(all)
	}

	var all []Finding
	if f := compareStatusCodes(endpoint, bExs[0].Response.Status, cExs[0].Response.Status); f != nil {
		all = append(all, *f)
	}

	bNode := mergeResponseNodes(bExs)
	cNode := mergeResponseNodes(cExs)
	if bNode != nil && cNode != nil {
		bSchema := schema.ToJSONSchema(bNode)
		cSchema := schema.ToJSONSchema(cNode)
		compareMergedSchemas(endpoint, "$", bSchema, cSchema, &all)
	}
	return deduplicateFindings(all)
}

func mergeResponseNodes(exs []tape.Exchange) *schema.Node {
	var root *schema.Node
	for _, ex := range exs {
		raw, err := tape.DecodeBody(ex.Response.Body, ex.Response.BodyEncoding)
		if err != nil || len(raw) == 0 {
			continue
		}
		node, err := schema.InferJSON(raw)
		if err != nil {
			continue
		}
		root = schema.Merge(root, node)
	}
	return root
}

func compareMergedSchemas(endpoint, path string, base, cand map[string]any, out *[]Finding) {
	bt := fmt.Sprint(base["type"])
	ct := fmt.Sprint(cand["type"])
	if bt != ct && base["type"] != nil && cand["type"] != nil {
		*out = append(*out, Finding{
			Severity:  SeverityBreaking,
			Kind:      KindTypeChanged,
			Endpoint:  endpoint,
			Path:      path,
			Baseline:  bt,
			Candidate: ct,
			Message:   fmt.Sprintf("schema type changed at %s: %s -> %s", path, bt, ct),
		})
		return
	}
	bProps, _ := base["properties"].(map[string]any)
	cProps, _ := cand["properties"].(map[string]any)
	for k, bv := range bProps {
		cp := path + "." + k
		cv, ok := cProps[k]
		if !ok {
			*out = append(*out, Finding{
				Severity:  SeverityBreaking,
				Kind:      KindFieldRemoved,
				Endpoint:  endpoint,
				Path:      cp,
				Baseline:  fmt.Sprint(bv.(map[string]any)["type"]),
				Candidate: "<missing>",
				Message:   fmt.Sprintf("breaking: field %s removed", cp),
			})
			continue
		}
		bm, okB := bv.(map[string]any)
		cm, okC := cv.(map[string]any)
		if okB && okC {
			compareMergedSchemas(endpoint, cp, bm, cm, out)
		}
	}
	for k, cv := range cProps {
		if _, ok := bProps[k]; !ok {
			cp := path + "." + k
			*out = append(*out, Finding{
				Severity:  SeverityInfo,
				Kind:      KindFieldAdded,
				Endpoint:  endpoint,
				Path:      cp,
				Baseline:  "<missing>",
				Candidate: fmt.Sprint(cv.(map[string]any)["type"]),
				Message:   fmt.Sprintf("additive field %s added", cp),
			})
		}
	}
}

func compareStatusCodes(endpoint string, baseStatus, candStatus int) *Finding {
	if baseStatus == candStatus {
		return nil
	}
	sev := SeverityWarning
	kind := KindStatusChanged
	if baseStatus >= 200 && baseStatus < 300 && candStatus >= 400 {
		sev = SeverityBreaking
		kind = KindStatusRegression
	}
	return &Finding{
		Severity:  sev,
		Kind:      kind,
		Endpoint:  endpoint,
		Baseline:  fmt.Sprintf("%d", baseStatus),
		Candidate: fmt.Sprintf("%d", candStatus),
		Message:   fmt.Sprintf("status changed from %d to %d", baseStatus, candStatus),
	}
}

func groupByEndpoint(clusterer *schema.PathClusterer, exchanges []tape.Exchange) map[string][]tape.Exchange {
	groups := make(map[string][]tape.Exchange)
	for _, ex := range exchanges {
		tpl, _ := clusterer.Template(ex.Request.Path)
		ep := strings.ToUpper(ex.Request.Method) + " " + tpl
		groups[ep] = append(groups[ep], ex)
	}
	return groups
}

func deduplicateFindings(in []Finding) []Finding {
	seen := make(map[string]struct{}, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := string(f.Severity) + "|" + string(f.Kind) + "|" + f.Endpoint + "|" + f.Path + "|" + f.Message
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, f)
	}
	return out
}

func summarizeReport(findings []Finding, endpoints int) Summary {
	var s Summary
	s.EndpointsCompared = endpoints
	s.TotalFindings = len(findings)
	for _, f := range findings {
		switch f.Severity {
		case SeverityBreaking:
			s.Breaking++
		case SeverityWarning:
			s.Warnings++
		case SeverityInfo:
			s.Info++
		}
	}
	s.Passed = s.Breaking == 0
	return s
}
