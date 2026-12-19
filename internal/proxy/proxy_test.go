package proxy

import "testing"

func TestParseScutilProxy(t *testing.T) {
	sample := `<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
}`
	u := ParseScutilProxy(sample)
	if u == nil {
		t.Fatal("expected non-nil proxy URL")
	}
	if u.String() != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected proxy URL: %s", u.String())
	}
}
