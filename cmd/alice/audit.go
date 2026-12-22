package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
	"github.com/kaka-milan-22/AnB/v3/internal/strength"
)

// audit — after the Bob policy check, inspect metadata without decryption. It
// reads only what's already in vault.json. Flags three things:
//   - weak secrets (entropy in the "weak" tier, ~<28 bit)
//   - entries lagging the newest master-key version seen locally
//   - entries with no strength metadata yet (need `alice backfill-meta`)
//
// Staleness is inferred from the highest keyEpoch present; for the
// authoritative current K version, see `bob list-keys` / `alice rekey-status`.
// --strict exits non-zero when any issue is found (handy in CI).
func cmdAudit(args []string) error {
	fs := newFS("audit")
	dir := dirFlag(fs)
	strict := fs.Bool("strict", false, "exit non-zero if any issue is found")
	ignore := fs.String("ignore", "", "comma-separated globs to exclude from findings (e.g. '*user*,*-login')")
	parse(fs, args)
	if err := check(*dir, "audit"); err != nil {
		return err
	}

	s := localvault.Open(*dir)
	v, err := s.Load()
	if err != nil {
		return err
	}
	listing := v.List()
	if len(listing) == 0 {
		fmt.Println("Vault is empty — nothing to audit.")
		return nil
	}

	// --ignore drops matching keys from every finding (e.g. usernames, which
	// are legitimately low-entropy and would otherwise show as "weak").
	var patterns []string
	for _, p := range strings.Split(*ignore, ",") {
		if p = strings.TrimSpace(p); p != "" {
			patterns = append(patterns, p)
		}
	}
	ignored := 0
	if len(patterns) > 0 {
		kept := listing[:0]
		for _, l := range listing {
			skip := false
			for _, pat := range patterns {
				if ok, merr := filepath.Match(pat, l.Key); merr == nil && ok {
					skip = true
					break
				}
			}
			if skip {
				ignored++
				continue
			}
			kept = append(kept, l)
		}
		listing = kept
	}

	// Newest master-key version seen locally; entries below it lag behind.
	maxEpoch := 0
	for _, e := range v.Secrets {
		for _, h := range e.History {
			maxEpoch = max(maxEpoch, h.KeyEpoch)
		}
	}
	for _, l := range listing {
		if l.KeyEpoch > maxEpoch {
			maxEpoch = l.KeyEpoch
		}
	}

	var weak, stale, missing []localvault.Listing
	for _, l := range listing {
		if l.EntropyBits == 0 {
			missing = append(missing, l)
		} else if strength.Tier(l.EntropyBits) == "weak" {
			weak = append(weak, l)
		}
		for _, h := range v.Secrets[l.Key].History {
			if h.KeyEpoch < maxEpoch {
				stale = append(stale, localvault.Listing{Key: fmt.Sprintf("%s (revision %d)", l.Key, h.Revision), KeyEpoch: h.KeyEpoch})
			}
		}
		if l.KeyEpoch != 0 && l.KeyEpoch < maxEpoch {
			stale = append(stale, l)
		}
	}

	fmt.Printf("Audited %d secret%s (local metadata only).\n", len(listing), plural(len(listing)))

	fmt.Println("\nWeak secrets (entropy in the weak tier, ~<28 bit):")
	if len(weak) == 0 {
		fmt.Println("  none")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		for _, l := range weak {
			fmt.Fprintf(tw, "  %s\t~%d bit\t%d bytes\n", red(l.Key), l.EntropyBits, l.LenBytes)
		}
		tw.Flush()
	}

	fmt.Printf("\nStale master key (below the newest version seen, v%d):\n", maxEpoch)
	if len(stale) == 0 {
		fmt.Println("  none")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		for _, l := range stale {
			fmt.Fprintf(tw, "  %s\tv%d\n", l.Key, l.KeyEpoch)
		}
		tw.Flush()
		fmt.Println("  → run `alice rekey` to migrate them to the current K.")
	}

	fmt.Println("\nMissing strength metadata:")
	if len(missing) == 0 {
		fmt.Println("  none")
	} else {
		for _, l := range missing {
			fmt.Printf("  %s\n", l.Key)
		}
		fmt.Println("  → run `alice backfill-meta` to populate them.")
	}

	issues := len(weak) + len(stale) + len(missing)
	fmt.Printf("\nSummary: %d weak, %d stale, %d missing metadata", len(weak), len(stale), len(missing))
	if ignored > 0 {
		fmt.Printf(" (%d ignored)", ignored)
	}
	fmt.Println(".")
	if *strict && issues > 0 {
		os.Exit(1)
	}
	return nil
}
