package analyze

import "testing"

func TestMozLz4(t *testing.T) {
	// literal-only LZ4 block: token 0xF0 (15+ literals), extra length, data
	payload := `{"windows":[{"tabs":[{"entries":[{"url":"https://www.binance.com/en/my/wallet"}]}]}]}`
	n := len(payload)
	blk := []byte{0xF0}
	rest := n - 15
	for rest >= 255 {
		blk = append(blk, 255)
		rest -= 255
	}
	blk = append(blk, byte(rest))
	blk = append(blk, payload...)
	hdr := []byte("mozLz40\x00")
	hdr = append(hdr, byte(n), byte(n>>8), 0, 0)
	out, err := mozLz4(append(hdr, blk...))
	if err != nil || string(out) != payload {
		t.Fatalf("got %q, %v", out, err)
	}
	// with a back-reference: "abcabcabcabc"
	blk2 := []byte{0x35, 'a', 'b', 'c', 3, 0, 0x00}
	out, _ = lz4Block(blk2[:6], 12)
	if string(out) != "abcabcabcabc" {
		t.Fatalf("match copy: %q", out)
	}
}
