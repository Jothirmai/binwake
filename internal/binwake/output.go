package binwake

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
)

type junitCase struct {
	Name    string        `xml:"name,attr"`
	Failure *junitMessage `xml:"failure,omitempty"`
	Error   *junitMessage `xml:"error,omitempty"`
	Skipped *struct{}     `xml:"skipped,omitempty"`
}
type junitMessage struct {
	Message string `xml:",chardata"`
}
type junitSuite struct {
	XMLName                          xml.Name `xml:"testsuite"`
	Name                             string   `xml:"name,attr"`
	Tests, Failures, Errors, Skipped int
	Cases                            []junitCase `xml:"testcase"`
}

func WriteJUnit(w io.Writer, r Report) error {
	s := junitSuite{Name: "binwake", Tests: len(r.Results)}
	for _, x := range r.Results {
		c := junitCase{Name: x.Platform + " " + x.Digest}
		msg := ""
		for _, f := range x.Findings {
			msg += f.Code + ": " + f.Message + " " + f.Path + "\n"
		}
		switch x.Status {
		case Fail:
			s.Failures++
			c.Failure = &junitMessage{msg}
		case Unknown:
			s.Errors++
			c.Error = &junitMessage{msg}
		case Skipped:
			s.Skipped++
			c.Skipped = &struct{}{}
		}
		s.Cases = append(s.Cases, c)
	}
	// Explicit JUnit counters and standard testcase children.
	e := xml.NewEncoder(w)
	e.Indent("", "  ")
	type suite struct {
		XMLName  xml.Name    `xml:"testsuite"`
		Name     string      `xml:"name,attr"`
		Tests    int         `xml:"tests,attr"`
		Failures int         `xml:"failures,attr"`
		Errors   int         `xml:"errors,attr"`
		Skipped  int         `xml:"skipped,attr"`
		Cases    []junitCase `xml:"testcase"`
	}
	return e.Encode(suite{Name: s.Name, Tests: s.Tests, Failures: s.Failures, Errors: s.Errors, Skipped: s.Skipped, Cases: s.Cases})
}

// No fabricated source file/line locations: container paths are properties,
// not repository paths. SARIF findings can be consumed by generic clients.
func WriteSARIF(w io.Writer, r Report) error {
	results := []any{}
	for _, x := range r.Results {
		if x.Status == Pass || x.Status == Skipped {
			continue
		}
		level := "warning"
		if x.Status == Fail {
			level = "error"
		}
		for _, f := range x.Findings {
			results = append(results, map[string]any{"ruleId": f.Code, "level": level, "message": map[string]string{"text": fmt.Sprintf("%s: %s", x.Platform, f.Message)}, "properties": map[string]string{"imagePath": f.Path, "imageDigest": x.Digest, "platform": x.Platform, "status": string(x.Status)}})
		}
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []any{map[string]any{"tool": map[string]any{"driver": map[string]string{"name": "Binwake", "informationUri": "https://github.com/Jothirmai/binwake"}}, "results": results}}})
}
