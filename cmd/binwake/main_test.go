package main

import (
	"bytes"
	"testing"
)

func TestCLIUsage(t *testing.T) {
	for _, x := range []struct {
		args []string
		want int
	}{{[]string{"version"}, 0}, {[]string{"nonsense"}, 2}, {[]string{"check"}, 2}, {[]string{"check", "--platform", "linux/386", "foo"}, 2}, {[]string{"check", "--layout", "missing"}, 2}} {
		var out, err bytes.Buffer
		if got := run(x.args, &out, &err); got != x.want {
			t.Errorf("%v -> %d, want %d: %s %s", x.args, got, x.want, out.String(), err.String())
		}
	}
}
