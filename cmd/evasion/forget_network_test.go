package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestForgetNetworkEntriesKeepsOtherNetworks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rotation.json")
	_ = os.WriteFile(path, []byte(`{"version":2,"networks":{"here":{"a":1},"there":{"b":2}}}`), 0o644)
	n, err := forgetNetworkEntries(path, []string{"here", ""})
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	var doc struct {
		Version  int                        `json:"version"`
		Networks map[string]json.RawMessage `json:"networks"`
	}
	data, _ := os.ReadFile(path)
	if json.Unmarshal(data, &doc) != nil || doc.Version != 2 || len(doc.Networks) != 1 || doc.Networks["there"] == nil {
		t.Fatalf("документ искажён: %s", data)
	}
	if n, err := forgetNetworkEntries(filepath.Join(dir, "none.json"), []string{"here"}); n != 0 || err != nil {
		t.Fatalf("нет файла: %d %v", n, err)
	}
	broken := filepath.Join(dir, "evolved.json")
	_ = os.WriteFile(broken, []byte(`{oops`), 0o644)
	if n, err := forgetNetworkEntries(broken, []string{"here"}); n != 0 || err != nil {
		t.Fatalf("битый файл: %d %v", n, err)
	}
	if data, _ := os.ReadFile(broken); string(data) != `{oops` {
		t.Fatal("битый файл переписан")
	}
}
