//go:build !linux

package agent

// AllowSlowStop is not needed: Windows doesn't signal a service's children.
func AllowSlowStop() {}

func RemoveSlowStop() {}
