//go:build linux

package sensor

import "golang.org/x/sys/unix"

// Flags whose values differ between architectures come from x/sys/unix,
// which matches the GOARCH leashd is built for, and so the kernel's.
var openFlagNames = []struct {
	bit  uint32
	name string
}{
	{unix.O_CREAT, "O_CREAT"},
	{unix.O_EXCL, "O_EXCL"},
	{unix.O_TRUNC, "O_TRUNC"},
	{unix.O_APPEND, "O_APPEND"},
	{unix.O_DIRECTORY, "O_DIRECTORY"},
	{unix.O_NOFOLLOW, "O_NOFOLLOW"},
}

// openFlags names the access mode and the flags that matter for what a
// process does with a file.
func openFlags(f uint32) []string {
	var names []string
	switch f & unix.O_ACCMODE {
	case unix.O_RDONLY:
		names = append(names, "O_RDONLY")
	case unix.O_WRONLY:
		names = append(names, "O_WRONLY")
	case unix.O_RDWR:
		names = append(names, "O_RDWR")
	}
	for _, fl := range openFlagNames {
		if f&fl.bit != 0 {
			names = append(names, fl.name)
		}
	}
	return names
}
