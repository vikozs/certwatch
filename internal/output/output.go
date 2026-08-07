package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/vikozs/certwatch/internal/model"
)

var Color = true

func c(code, s string) string {
	if !Color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func sev(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return c("1;31", s.String())
	case model.SevWarning:
		return c("1;33", s.String())
	default:
		return c("36", s.String())
	}
}

func Table(w io.Writer, fs []model.Finding) {
	if len(fs) == 0 {
		fmt.Fprintln(w, c("32", "No certificate issues found."))
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, c("1", "SEVERITY\tDAYS\tOBJECT\tISSUE"))
	for _, f := range fs {
		d := "-"
		if f.DaysLeft != nil {
			d = fmt.Sprintf("%d", *f.DaysLeft)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", sev(f.Severity), d, f.Object, f.Title)
	}
	tw.Flush()
	fmt.Fprintf(w, "\n%d finding(s). Run %s for detail.\n", len(fs), c("1", "certwatch explain"))
}

func Explain(w io.Writer, fs []model.Finding) {
	for i, f := range fs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s  %s\n", sev(f.Severity), c("1", f.Title))
		fmt.Fprintf(w, "%s  rule=%s\n", f.Object, f.Rule)
		if f.DaysLeft != nil {
			fmt.Fprintf(w, "days until expiry: %d\n", *f.DaysLeft)
		}
		fmt.Fprintln(w, "\n"+c("1", "WHAT")+"\n"+wrap(f.Detail, 76, ""))
		if len(f.Evidence) > 0 {
			fmt.Fprintln(w, "\n"+c("1", "EVIDENCE"))
			for _, e := range f.Evidence {
				fmt.Fprintln(w, "  - "+e)
			}
		}
		if f.Remedy != "" {
			fmt.Fprintln(w, "\n"+c("1", "FIX")+"\n"+wrap(f.Remedy, 76, ""))
		}
	}
}

func JSON(w io.Writer, fs []model.Finding) error {
	if fs == nil {
		fs = []model.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"findings": fs,
		"summary": map[string]int{
			"total":    len(fs),
			"critical": count(fs, model.SevCritical),
			"warning":  count(fs, model.SevWarning),
			"info":     count(fs, model.SevInfo),
		},
	})
}

func count(fs []model.Finding, s model.Severity) int {
	n := 0
	for _, f := range fs {
		if f.Severity == s {
			n++
		}
	}
	return n
}

func wrap(s string, width int, cont string) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := words[0]
	for _, w := range words[1:] {
		if len(line)+1+len(w) > width {
			b.WriteString(line + "\n" + cont)
			line = w
			continue
		}
		line += " " + w
	}
	b.WriteString(line)
	return b.String()
}
