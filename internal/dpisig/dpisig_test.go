package dpisig

import "testing"

func TestParseReplyHead(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want ReplyHead
		ok   bool
	}{
		{"redirect", "HTTP/1.1 302 Found\r\nServer: x\r\nLocation: http://warning.rt.ru/?id=1\r\n\r\n", ReplyHead{302, "http://warning.rt.ru/?id=1"}, true},
		{"lowercase header", "HTTP/1.0 307 Temporary\nlocation:  https://a.example/ \n\n", ReplyHead{307, "https://a.example/"}, true},
		{"ok", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", ReplyHead{Status: 200}, true},
		{"location in body ignored", "HTTP/1.1 302 Found\r\n\r\nLocation: http://x.example/", ReplyHead{Status: 302}, true},
		{"not http", "\x16\x03\x01\x00", ReplyHead{}, false},
		{"bad code", "HTTP/1.1 3020 X\r\n", ReplyHead{}, false},
		{"empty", "", ReplyHead{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ParseReplyHead([]byte(tc.in))
			if ok != tc.ok || got != tc.want {
				t.Fatalf("got %+v ok=%v, want %+v ok=%v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestForeignRedirect(t *testing.T) {
	for _, tc := range []struct {
		status   int
		location string
		host     string
		want     bool
	}{
		{302, "http://warning.rt.ru/", "rutracker.org", true},
		{307, "https://blocked.mts.ru/x", "www.linkedin.com:443", true},
		{301, "https://www.youtube.com/", "youtube.com", false},
		{302, "https://consent.youtube.com/m", "www.youtube.com", false},
		{302, "/login", "example.com", false},
		{302, "https://example.co.uk/", "shop.example.co.uk", false},
		{302, "https://other.co.uk/", "example.co.uk", true},
		{302, "http://10.0.0.1/stub", "example.com", true},
		{200, "http://warning.rt.ru/", "example.com", false},
		{302, "", "example.com", false},
		{302, "https://Example.COM./a", "example.com", false},
	} {
		got := ForeignRedirect(ReplyHead{Status: tc.status, Location: tc.location}, tc.host)
		if got != tc.want {
			t.Errorf("%d %q from %q: got %v, want %v", tc.status, tc.location, tc.host, got, tc.want)
		}
	}
}

func TestForgedReset(t *testing.T) {
	for _, tc := range []struct {
		syn, rst uint8
		want     bool
	}{
		{52, 52, false},
		{52, 53, false},
		{52, 60, true},
		{116, 52, true},
		{60, 58, true},
	} {
		if got := ForgedReset(tc.syn, tc.rst); got != tc.want {
			t.Errorf("ForgedReset(%d, %d) = %v, want %v", tc.syn, tc.rst, got, tc.want)
		}
	}
}
