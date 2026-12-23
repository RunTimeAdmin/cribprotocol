package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/RunTimeAdmin/cribprotocol/attest"
)

// show prints untrusted free text: cleaned, whitespace runs collapsed, and cut short, so a
// note cannot pad itself across the terminal width to fake a line of verify's own output.
func show(s string) string {
	s = strings.Join(strings.Fields(attest.Clean(s)), " ")
	const max = 100
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + fmt.Sprintf("... (%d more characters)", len(r)-max)
	}
	return s
}

func printReport(w io.Writer, rep *attest.Report, logLine func(attest.SidecarReport) string) {
	c := attest.Clean
	for _, r := range rep.Sidecars {
		fmt.Fprintln(w, show(r.Name))
		if r.Err != nil {
			fmt.Fprintf(w, "  INVALID   %s\n\n", show(r.Err.Error()))
			continue
		}
		p := r.Statement.Predicate
		trust := "not in your policy"
		if r.Trusted {
			trust = "trusted"
			if r.Label != "" {
				trust += ": " + c(r.Label)
			}
		}
		fmt.Fprintf(w, "  attester  %s (%s)\n", p.Attester.Key, trust)
		if p.Attester.NameHint != "" {
			fmt.Fprintf(w, "  name hint %s (unverified)\n", show(p.Attester.NameHint))
		}
		fmt.Fprintf(w, "  signed at %s (attester's own clock)\n", p.AttestedAt)
		if a := p.Archive; a != nil {
			fmt.Fprintf(w, "  archive   %s %s@%s\n", show(a.Kind), show(a.RepoID), show(a.Revision))
			if a.ManifestDigest != "" {
				fmt.Fprintf(w, "  manifest  openface digest %s\n", a.ManifestDigest)
			}
		}
		fmt.Fprintf(w, "  subjects  %d files\n", len(r.Statement.Subject))
		if len(p.Checks) == 0 {
			fmt.Fprintln(w, "  checks    none stated")
		}
		for _, ch := range p.Checks {
			extra := show(strings.Join([]string{ch.Tool, ch.Detail}, " "))
			if _, known := attest.KnownChecks[ch.Type]; !known {
				extra += "  (unknown type, never counted)"
			}
			fmt.Fprintf(w, "  check     %-18s %-7s %s\n", c(ch.Type), c(ch.Result), extra)
		}
		if p.Note != "" {
			fmt.Fprintf(w, "  note      %s\n", show(p.Note))
		}
		if logLine != nil {
			fmt.Fprintf(w, "  logged    %s\n", c(logLine(r)))
		}
		for _, pr := range r.Problems {
			fmt.Fprintf(w, "  PROBLEM   %s\n", show(pr))
		}
		if r.Withdrawn != "" {
			fmt.Fprintf(w, "  WITHDRAWN by the attester: %s\n", show(r.Withdrawn))
		}
		if rep.RequireLog && !r.Logged {
			fmt.Fprintln(w, "  NOT LOGGED your policy counts only sidecars in the log")
		}
		for _, fc := range r.FailedChecks {
			fmt.Fprintf(w, "  FAILED    the attester reports %s as fail\n", c(fc))
		}
		for _, mc := range r.MissingChecks {
			fmt.Fprintf(w, "  MISSING   required check %s (pass)\n", mc)
		}
		for _, cf := range r.Conflicts {
			names := make([]string, len(cf.Others))
			for i, n := range cf.Others {
				names[i] = show(n)
			}
			fmt.Fprintf(w, "  CONFLICT  this key also signed %s as %s, over the same files, in %s\n", c(cf.Check), cf.Result, strings.Join(names, ", "))
		}
		switch {
		case r.Counted:
			fmt.Fprintln(w, "  counted   yes")
		case r.Duplicate:
			fmt.Fprintln(w, "  counted   no, this key was already counted")
		default:
			fmt.Fprintln(w, "  counted   no")
		}
		fmt.Fprintln(w)
	}
	verdict := "NOT MET"
	if rep.Met {
		verdict = "MET"
	}
	fmt.Fprintf(w, "policy %s: %d trusted attester(s) counted, %d required\n", verdict, rep.Counted, rep.Threshold)
}
