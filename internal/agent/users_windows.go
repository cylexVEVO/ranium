package agent

import (
	"context"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WTS_INFO_CLASS values, from wtsapi32.h.
const (
	wtsUserName   = 5
	wtsDomainName = 7
)

var procWTSQuerySessionInformation = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// loggedInUsers returns the user of each console and Remote Desktop session,
// including disconnected ones, whose user is still logged in. gopsutil does
// not implement this on Windows. A user with several sessions appears more
// than once.
func loggedInUsers(_ context.Context) ([]string, error) {
	var first *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &first, &count); err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(first)))

	// Local accounts have the computer's NetBIOS name as their domain.
	computer, err := windows.ComputerName()
	if err != nil {
		return nil, fmt.Errorf("computer name: %w", err)
	}

	var names []string
	var firstErr error
	for _, s := range unsafe.Slice(first, count) {
		user, err := wtsSessionString(s.SessionID, wtsUserName)
		if err != nil {
			// The session may have ended since it was listed.
			if firstErr == nil {
				firstErr = fmt.Errorf("query session %d: %w", s.SessionID, err)
			}
			continue
		}
		if user == "" { // services, the logon screen and listeners
			continue
		}
		domain, _ := wtsSessionString(s.SessionID, wtsDomainName)
		names = append(names, sessionUser(domain, user, computer))
	}
	if len(names) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return names, nil
}

// sessionUser formats an account as DOMAIN\user, or just user for a local
// account so that the same local user groups together across endpoints.
func sessionUser(domain, user, computer string) string {
	if domain == "" || strings.EqualFold(domain, computer) {
		return user
	}
	return domain + `\` + user
}

func wtsSessionString(session uint32, class uintptr) (string, error) {
	var buf *uint16
	var size uint32
	r, _, err := procWTSQuerySessionInformation.Call(0, uintptr(session), class,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return "", err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf), nil
}
