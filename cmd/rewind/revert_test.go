package main

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// TestRail2_NoRevertEverythingFlag walks the command's flag surface
// looking for any way to say "all of them".
//
// Rail 2 is a promise about the command line as much as about the
// engine, and a contributor adding a convenience flag is exactly how
// such a promise gets broken — with the best of intentions, in a change
// whose diff looks helpful. This test fails that change.
func TestRail2_NoRevertEverythingFlag(t *testing.T) {
	banned := []string{"all", "everything", "every", "recursive", "full", "whole", "complete"}

	cmd := newRevertCommand()
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		for _, word := range banned {
			if f.Name == word || strings.HasPrefix(f.Name, word+"-") || strings.HasSuffix(f.Name, "-"+word) {
				t.Errorf("revert has a --%s flag. There is no whole-machine revert in v1; see rail 2 in docs/adr/0002-revert-safety.md", f.Name)
			}
			if f.Shorthand == "a" {
				t.Errorf("revert has a -a shorthand on --%s, which reads as \"all\"", f.Name)
			}
		}
	})

	if cmd.Flags().Lookup("change") == nil {
		t.Fatal("revert has no --change flag, so the selective path this test guards does not exist")
	}
}

// TestRail1_ApplyIsOffByDefault proves the flag that makes something
// happen defaults to off.
func TestRail1_ApplyIsOffByDefault(t *testing.T) {
	f := newRevertCommand().Flags().Lookup("apply")
	if f == nil {
		t.Fatal("revert has no --apply flag")
	}
	if f.DefValue != "false" {
		t.Fatalf("--apply defaults to %q; a revert must change nothing unless it is asked to", f.DefValue)
	}
}

// TestRail4_ForceHelpSaysWhatItDoesNotSkip proves the flag's own help
// text carries the limit.
//
// An operator reaching for --force is usually in a hurry, and the help
// text is the last place they might learn that it does not switch off
// the validation or the confirmation timer.
func TestRail4_ForceHelpSaysWhatItDoesNotSkip(t *testing.T) {
	f := newRevertCommand().Flags().Lookup("force")
	if f == nil {
		t.Fatal("revert has no --force flag")
	}
	for _, word := range []string{"skips that check and nothing else", "confirmation timer"} {
		if !strings.Contains(f.Usage, word) {
			t.Errorf("--force help does not mention %q: %s", word, f.Usage)
		}
	}
}

// TestParseChangeIDs covers the selection parser, including the empty
// case rail 2 turns into an error rather than into "everything".
func TestParseChangeIDs(t *testing.T) {
	cases := []struct {
		name    string
		in      []string
		want    []int
		wantErr bool
	}{
		{name: "one", in: []string{"3"}, want: []int{3}},
		{name: "comma separated", in: []string{"3,7"}, want: []int{3, 7}},
		{name: "repeated flag", in: []string{"3", "7"}, want: []int{3, 7}},
		{name: "spaces are tolerated", in: []string{" 3 , 7 "}, want: []int{3, 7}},
		{name: "nothing at all", in: nil, wantErr: true},
		{name: "only separators", in: []string{",,"}, wantErr: true},
		{name: "not a number", in: []string{"three"}, wantErr: true},
		{name: "zero", in: []string{"0"}, wantErr: true},
		{name: "negative", in: []string{"-1"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseChangeIDs(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseChangeIDs(%v) = %v, want an error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseChangeIDs(%v): %v", tc.in, err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// TestRollbackRequiresExactlyOneMode proves the command an automated
// timer invokes cannot be run ambiguously.
func TestRollbackRequiresExactlyOneMode(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"neither", []string{}},
		{"both", []string{"--pending", "1700000000-abcd1234", "--expired"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRollbackCommand()
			cmd.SetArgs(tc.args)
			cmd.SetOut(&strings.Builder{})
			cmd.SetErr(&strings.Builder{})
			if err := cmd.Execute(); err == nil {
				t.Fatalf("rollback %v was accepted", tc.args)
			}
		})
	}
}
