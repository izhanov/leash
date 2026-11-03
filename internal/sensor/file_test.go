//go:build linux

package sensor

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestFailedOpen(t *testing.T) {
	for _, tc := range []struct {
		path, target string
		truncated    bool
		want         string
		wantTrunc    bool
	}{
		{"notes/hello.tx", "/home/u/proj", false, "/home/u/proj/notes/hello.tx", false},
		{"sub/../missing.txt", "/home/u/proj", false, "/home/u/proj/missing.txt", false},
		{"/etc/shadow", "", false, "/etc/shadow", false},
		{"x", "/", false, "/x", false},
		{"x", "/deep/dir", true, "/deep/dir/x", true},
	} {
		f := &File{Op: "open", Path: tc.path, Target: tc.target, TargetTruncated: tc.truncated, Dev: "0:0"}
		failedOpen(f, unix.ENOENT)
		if f.Path != tc.want || f.PathTruncated != tc.wantTrunc || f.Target != "" || f.Dev != "" || f.Error != "ENOENT" {
			t.Errorf("%q from %q: got %+v", tc.path, tc.target, *f)
		}
	}
}
