package targets

import "testing"

func TestInterestingName(t *testing.T) {
	yes := []string{"wallet.dat", "UTC--2024-01-01", "my seed.txt", "Ledger backup.docx", "metamask-export.js", "mnemonic.ts", ".env", "binance.xlsx", "keystore.json"}
	no := []string{"seed.ts", "ledger.service.ts", "crypto.js", "recovery.py", "walletConnect.tsx", "photo.jpg", "index.js"}
	for _, n := range yes {
		if InterestingName(n) == "" {
			t.Errorf("%s should match", n)
		}
	}
	for _, n := range no {
		if InterestingName(n) != "" {
			t.Errorf("%s should not match (%s)", n, InterestingName(n))
		}
	}
}
