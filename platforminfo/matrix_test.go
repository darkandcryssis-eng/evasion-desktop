package platforminfo

import "testing"

func TestMatrixWindowsAndDarwinAreCompleteAndHonest(t *testing.T) {
	for _, goos := range []string{"windows", "darwin"} {
		rows := Matrix(goos)
		if len(rows) < 6 {
			t.Fatalf("%s: too few rows (%d)", goos, len(rows))
		}
		seen := map[string]bool{}
		for _, r := range rows {
			if r.ID == "" || r.Name == "" || r.Detail == "" {
				t.Fatalf("%s: incomplete row %+v", goos, r)
			}
			if seen[r.ID] {
				t.Fatalf("%s: duplicate feature id %q", goos, r.ID)
			}
			seen[r.ID] = true
		}
		if !seen["dpi_desync"] || !seen["inbound_observe"] || !seen["dns_shield"] || !seen["auto_update"] {
			t.Fatalf("%s: missing core feature rows", goos)
		}
	}
	// Verify macOS honestly marks auto_update as planned until Developer ID notarization.
	for _, r := range Matrix("darwin") {
		if r.ID == "auto_update" && r.Status != StatusPlanned {
			t.Fatalf("darwin auto_update status=%q want planned", r.Status)
		}
		if r.ID == "inbound_observe" && r.Status != StatusSupported {
			t.Fatalf("darwin inbound_observe status=%q want supported", r.Status)
		}
	}
}
