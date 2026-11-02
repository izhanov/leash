//go:build linux

package sensor

import (
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/izhanov/leash/internal/loader"
)

// fileOp decodes a file record; paths holds the path and the target back to
// back.
func fileOp(e *loader.FileEvent, paths []byte) (*File, error) {
	f := &File{
		Path:          string(paths[:e.PathLen]),
		PathTruncated: e.PathTruncated != 0,
		Dev:           fmt.Sprintf("%d:%d", e.Dev>>20, e.Dev&0xfffff),
		Ino:           e.Ino,
	}
	switch e.Op {
	case loader.FileOpen:
		f.Op = "open"
		f.Flags = openFlags(e.Flags)
	case loader.FileRename:
		f.Op = "rename"
		f.Flags = renameFlags(e.Flags)
	case loader.FileUnlink:
		f.Op = "unlink"
	case loader.FileMkdir:
		f.Op = "mkdir"
		f.Mode = fmt.Sprintf("%04o", e.Mode&0o7777)
	case loader.FileRmdir:
		f.Op = "rmdir"
	case loader.FileChmod:
		f.Op = "chmod"
		f.Mode = fmt.Sprintf("%04o", e.Mode&0o7777)
	case loader.FileLink:
		f.Op = "link"
	case loader.FileSymlink:
		f.Op = "symlink"
	default:
		return nil, fmt.Errorf("unknown file op %d", e.Op)
	}
	if e.TargetLen > 0 || e.TargetTruncated != 0 {
		f.Target = string(paths[e.PathLen:])
		f.TargetTruncated = e.TargetTruncated != 0
	}
	return f, nil
}

func renameFlags(fl uint32) []string {
	var names []string
	for _, n := range []struct {
		bit  uint32
		name string
	}{
		{unix.RENAME_NOREPLACE, "RENAME_NOREPLACE"},
		{unix.RENAME_EXCHANGE, "RENAME_EXCHANGE"},
		{unix.RENAME_WHITEOUT, "RENAME_WHITEOUT"},
	} {
		if fl&n.bit != 0 {
			names = append(names, n.name)
		}
	}
	return names
}
