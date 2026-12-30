package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vikozs/certwatch/internal/model"
)

var Color = true

func c(code, s string) string {
	if !Color {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func sevColor(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return "1;31"
	case model.SevWarning:
		return "1;33"
	default:
		return "36"
	}
}

// Clean makes text from the cluster or from someone else's certificate safe to
// print: control and other invisible characters become visible escapes, so a
// crafted name can neither move the cursor nor hide a line.
func Clean(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += n
	}
	return b.String()
}

// Table prints one line per finding. incomplete lists what could not be
// checked; when it is not empty the scan is never described as clean.
func Table(w io.Writer, fs []model.Finding, incomplete []string) {
	if len(fs) == 0 {
		none(w, incomplete)
		return
	}
	rows := [][]string{{"SEVERITY", "DAYS", "OBJECT", "ISSUE"}}
	for _, f := range fs {
		d := "-"
		if f.DaysLeft != nil {
			d = fmt.Sprintf("%d", *f.DaysLeft)
		}
		rows = append(rows, []string{f.Severity.String(), d, Clean(f.Object), Clean(f.Title)})
	}
	width := make([]int, 4)
	for _, r := range rows {
		for i, cell := range r {
			width[i] = max(width[i], utf8.RuneCountInString(cell))
		}
	}
	for n, r := range rows {
		for i, cell := range r {
			// Pad first, colour second: escape codes must not count as width.
			text := cell
			if i < len(r)-1 {
				text += strings.Repeat(" ", width[i]-utf8.RuneCountInString(cell)+2)
			}
			switch {
			case n == 0:
				text = c("1", text)
			case i == 0:
				text = c(sevColor(fs[n-1].Severity), text)
			}
			fmt.Fprint(w, text)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "\n%d finding(s). Run %s for detail.\n", len(fs), c("1", "certwatch explain"))
	notChecked(w, incomplete)
}

func none(w io.Writer, incomplete []string) {
	if len(incomplete) == 0 {
		fmt.Fprintln(w, c("32", "No certificate issues found."))
		return
	}
	fmt.Fprintln(w, c("1;33", "No certificate issues found in what could be checked, but the scan is INCOMPLETE."))
	notChecked(w, incomplete)
}

func notChecked(w io.Writer, incomplete []string) {
	if len(incomplete) == 0 {
		return
	}
	fmt.Fprintln(w, "\n"+c("1;33", fmt.Sprintf("NOT CHECKED (%d)", len(incomplete))))
	for _, s := range incomplete {
		fmt.Fprintln(w, "  - "+Clean(s))
	}
}

func Explain(w io.Writer, fs []model.Finding, incomplete []string) {
	if len(fs) == 0 {
		none(w, incomplete)
		return
	}
	for i, f := range fs {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s  %s\n", c(sevColor(f.Severity), f.Severity.String()), c("1", Clean(f.Title)))
		fmt.Fprintf(w, "%s  rule=%s\n", Clean(f.Object), f.Rule)
		if f.DaysLeft != nil {
			fmt.Fprintf(w, "days until expiry: %d\n", *f.DaysLeft)
		}
		fmt.Fprintln(w, "\n"+c("1", "WHAT")+"\n"+wrap(Clean(f.Detail), 76))
		if len(f.Evidence) > 0 {
			fmt.Fprintln(w, "\n"+c("1", "EVIDENCE"))
			for _, e := range f.Evidence {
				fmt.Fprintln(w, "  - "+Clean(e))
			}
		}
		if f.Remedy != "" {
			fmt.Fprintln(w, "\n"+c("1", "FIX")+"\n"+wrap(Clean(f.Remedy), 76))
		}
	}
	notChecked(w, incomplete)
}

func JSON(w io.Writer, fs []model.Finding, incomplete []string) error {
	if fs == nil {
		fs = []model.Finding{}
	}
	if incomplete == nil {
		incomplete = []string{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"findings":    fs,
		"complete":    len(incomplete) == 0,
		"not_checked": incomplete,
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

func wrap(s string, width int) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := words[0]
	for _, w := range words[1:] {
		if utf8.RuneCountInString(line)+1+utf8.RuneCountInString(w) > width {
			b.WriteString(line + "\n")
			line = w
			continue
		}
		line += " " + w
	}
	b.WriteString(line)
	return b.String()
}
