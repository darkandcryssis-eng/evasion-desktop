package strategy

import "testing"

func TestCover568SplitOverlap(t *testing.T) {
	b, ok := FakePreset(PresetTLSCover568VK)
	if !ok || len(b) < 505 || len(b) > 568 {
		t.Fatalf("preset %q: ok=%v len=%d", PresetTLSCover568VK, ok, len(b))
	}
	raw := `{"rules":[{"direction":"outbound","trigger":{"match":"client_hello"},"action":{"kind":"tcp_overlap","params":{"preset":"tls_cover_568_vk","offset":1}}}]}`
	if _, err := Unmarshal([]byte(raw), DefaultLimits()); err != nil {
		t.Fatalf("split-seqovl with the 568-byte cover rejected: %v", err)
	}
	for _, name := range CoverPresetNames() {
		if name == PresetTLSCover568VK {
			t.Fatal("568-byte cover must not be offered for end-overlap")
		}
	}
}
