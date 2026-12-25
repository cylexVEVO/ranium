//go:build !windows

package pkgmgr

func readUninstallKeys() ([]uninstallEntry, error) { return nil, ErrUnsupported }
