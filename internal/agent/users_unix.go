//go:build !windows

package agent

import (
	"context"

	"github.com/shirou/gopsutil/v4/host"
)

// loggedInUsers returns the user of each login session. A user with several
// sessions appears more than once.
func loggedInUsers(ctx context.Context) ([]string, error) {
	us, err := host.UsersWithContext(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(us))
	for _, u := range us {
		names = append(names, u.User)
	}
	return names, nil
}
