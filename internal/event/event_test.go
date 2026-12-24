package event

import "testing"

func TestSetURI(t *testing.T) {
	tests := []struct{ uri, host, path, query string }{
		{"/a/b?x=1", "", "/a/b", "x=1"},
		{"/nice%20ports%2C/Tri%6Eity.txt%2ebak", "", "/nice ports,/Trinity.txt.bak", ""},
		{"/p?q=1%2527+OR+1", "", "/p", "q=1' OR 1"},
		{"/bad%zz%41", "", "/bad%zzA", ""},
		{"http://h.example:81/x?y", "h.example:81", "/x", "y"},
		{"http://h.example", "h.example", "/", ""},
		{"/r?to=http://evil.example/", "", "/r", "to=http://evil.example/"},
		{"//a//b/./c/../d/?x", "", "/a/b/d", "x"},
		{"*", "", "*", ""},
		{"/trailing%", "", "/trailing%", ""},
	}
	for _, tt := range tests {
		var e Event
		e.SetURI(tt.uri)
		if e.Host != tt.host || e.Path != tt.path || e.Query != tt.query {
			t.Errorf("SetURI(%q) = host %q path %q query %q", tt.uri, e.Host, e.Path, e.Query)
		}
	}
}

func TestSetHeaderRedactsCredentials(t *testing.T) {
	var e Event
	e.SetHeader("Cookie", "session=secret")
	e.SetHeader("Authorization", "Bearer secret")
	e.SetHeader("User-Agent", "x/1")
	if e.Headers["cookie"] != "[redacted]" || e.Headers["authorization"] != "[redacted]" {
		t.Errorf("credentials kept: %v", e.Headers)
	}
	if e.UserAgent != "x/1" {
		t.Errorf("UserAgent = %q", e.UserAgent)
	}
}
