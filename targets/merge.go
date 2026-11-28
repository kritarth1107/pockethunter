package targets

import (
	"path/filepath"
	"strings"
)

// The researched lists (wallets_gen.go) are merged into the hand-written
// ones; hand-written entries win on conflicts.
func init() {
	for id, n := range ResearchChrome {
		if _, ok := WalletExtensions[id]; !ok {
			WalletExtensions[id] = n
		}
	}
	for id, n := range ResearchEdge {
		if _, ok := WalletExtensions[id]; !ok {
			WalletExtensions[id] = n + " (Edge)"
		}
	}
	for id, n := range ResearchFirefox {
		if _, ok := FirefoxWalletExtensions[id]; !ok {
			FirefoxWalletExtensions[id] = n
		}
	}
	Wallets = mergeWallets(Wallets, ResearchWinWallets)
	LinuxWallets = mergeWallets(LinuxWallets, ResearchLinuxWallets)
}

func mergeWallets(base, extra []Wallet) []Wallet {
	seen := map[string]bool{}
	for _, w := range base {
		seen[w.Base+"|"+strings.ToLower(w.Path)] = true
	}
	for _, w := range extra {
		k := w.Base + "|" + strings.ToLower(w.Path)
		if !seen[k] {
			seen[k] = true
			base = append(base, w)
		}
	}
	return base
}

// researchKeyFile reports whether name matches a researched wallet/key file pattern.
func researchKeyFile(l string) bool {
	for _, p := range ResearchKeyFiles {
		if ok, _ := filepath.Match(p, l); ok {
			return true
		}
	}
	return false
}
