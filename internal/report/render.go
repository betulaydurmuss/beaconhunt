package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/beaconhunt/internal/beacon"
)

// Formats lists the output formats Render accepts.
var Formats = []string{"table", "json", "markdown"}

// Render writes the summary and beacons in the named format.
func Render(w io.Writer, format string, s Summary, bs []beacon.Beacon) error {
	switch format {
	case "table", "":
		return table(w, s, bs)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if bs == nil {
			bs = []beacon.Beacon{}
		}
		return enc.Encode(struct {
			Summary Summary         `json:"summary"`
			Beacons []beacon.Beacon `json:"beacons"`
		}{s, bs})
	case "markdown", "md":
		return markdown(w, s, bs)
	default:
		return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
	}
}

func table(w io.Writer, s Summary, bs []beacon.Beacon) error {
	b := &errWriter{w: w}
	b.printf("beaconhunt: %d records, %d connections, %s\n", s.Lines, s.Conns, span(s))
	b.printf("conversations %d  scored %d  beacons %d  hosts %d  destinations %d  risk %d/100\n\n",
		s.Pairs, s.Candidates, s.Beacons, s.Hosts, s.Dests, s.Risk)
	if len(bs) == 0 {
		b.printf("no beacons\n")
		return b.err
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tSCORE\tSOURCE\tDESTINATION\tPERIOD\tJITTER\tCHECK-INS\tTECHNIQUE")
	for _, x := range bs {
		sev := strings.ToUpper(x.Severity.String())
		if x.Allowed {
			sev += " (allowed)"
		}
		fmt.Fprintf(tw, "%s\t%.3f\t%s\t%s:%d\t%s\t%.0f%%\t%d\t%s\n",
			sev, x.Score.Total, x.Src, x.Destination(), x.Port, beacon.Human(x.Period), x.Jitter*100, x.Checkins, techIDs(x))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	return b.err
}

func markdown(w io.Writer, s Summary, bs []beacon.Beacon) error {
	b := &errWriter{w: w}
	b.printf("# beaconhunt report\n\n")
	b.printf("Window: %s  \nConnections: %d, conversations: %d, risk: **%d/100**\n\n", span(s), s.Conns, s.Pairs, s.Risk)
	b.printf("## Beacons\n\n")
	if len(bs) == 0 {
		b.printf("No beacons.\n")
		return b.err
	}
	b.printf("| Severity | Score | Source | Destination | Period | Jitter | Check-ins | Techniques |\n|---|---:|---|---|---:|---:|---:|---|\n")
	for _, x := range bs {
		var links []string
		for _, t := range x.Techniques {
			links = append(links, fmt.Sprintf("[%s](%s)", t.ID, t.URL()))
		}
		sev := x.Severity.String()
		if x.Allowed {
			sev += " (allowed)"
		}
		b.printf("| %s | %.3f | %s | `%s:%d` | %s | %.0f%% | %d | %s |\n",
			sev, x.Score.Total, x.Src, x.Destination(), x.Port, beacon.Human(x.Period), x.Jitter*100, x.Checkins, strings.Join(links, " "))
	}
	b.printf("\n## Score breakdown\n\n| Destination | Skew | Dispersion | Coverage | Size |\n|---|---:|---:|---:|---:|\n")
	for _, x := range bs {
		b.printf("| `%s:%d` | %.2f | %.2f | %.2f | %.2f |\n", x.Destination(), x.Port, x.Score.Skew, x.Score.Dispersion, x.Score.Coverage, x.Score.Size)
	}
	return b.err
}

func techIDs(b beacon.Beacon) string {
	ids := make([]string, 0, len(b.Techniques))
	for _, t := range b.Techniques {
		ids = append(ids, t.ID)
	}
	return strings.Join(ids, ",")
}

func span(s Summary) string {
	if s.From.IsZero() {
		return "no timestamps"
	}
	return s.From.Format(time.DateTime) + " to " + s.To.Format(time.DateTime) + " UTC"
}

type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	e.err = err
	return n, err
}

func (e *errWriter) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(e, format, args...)
}
