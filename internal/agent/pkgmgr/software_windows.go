package pkgmgr

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// readUninstallKeys reads the machine-wide uninstall keys, which is what "Apps
// & features" shows. Win32_Product is not an option: querying it makes Windows
// Installer verify, and possibly repair, every package. Programs installed for
// a single user are left out, because their keys can only be read while that
// user is signed in.
func readUninstallKeys() ([]uninstallEntry, error) {
	var entries []uninstallEntry
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		found, err := readUninstallKey(view)
		if err != nil {
			return nil, err
		}
		entries = append(entries, found...)
	}
	if len(entries) == 0 {
		return nil, errors.New("no installed programs found in the registry")
	}
	return entries, nil
}

func readUninstallKey(view uint32) ([]uninstallEntry, error) {
	const path = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ|view)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open uninstall key: %w", err)
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("list uninstall key: %w", err)
	}
	var entries []uninstallEntry
	for _, n := range names {
		k, err := registry.OpenKey(root, n, registry.QUERY_VALUE|view)
		if err != nil {
			continue // removed meanwhile
		}
		e := uninstallEntry{view32: view == registry.WOW64_32KEY}
		// Missing values stay empty.
		e.displayName, _, _ = k.GetStringValue("DisplayName")
		e.displayVersion, _, _ = k.GetStringValue("DisplayVersion")
		e.publisher, _, _ = k.GetStringValue("Publisher")
		k.Close()
		entries = append(entries, e)
	}
	return entries, nil
}
