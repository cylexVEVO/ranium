package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"ranium/internal/proto"
)

type fakeManager struct{ reboot bool }

func (fakeManager) Name() string                                               { return "fake" }
func (fakeManager) Scan(context.Context, io.Writer) ([]proto.Update, error)    { return nil, nil }
func (fakeManager) Install(context.Context, string, []string, io.Writer) error { return nil }
func (m fakeManager) RebootRequired(context.Context) bool                      { return m.reboot }
func (fakeManager) Installed(context.Context, string, bool) ([]string, error)  { return nil, nil }

// Rollouts rely on a patch job saying whether a reboot follows. The reboot
// itself (after) is never run here.
func TestPatchReportsReboot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "{}") }))
	defer srv.Close()
	for _, c := range []struct {
		policy   string
		required bool
		want     string
	}{
		{proto.RebootNever, true, `{"reboot":false}`},
		{proto.RebootIfRequired, false, `{"reboot":false}`},
		{proto.RebootIfRequired, true, `{"reboot":true}`},
		{proto.RebootAlways, false, `{"reboot":true}`},
	} {
		a := &Agent{cfg: &Config{ServerURL: srv.URL}, http: srv.Client(), pm: fakeManager{c.required}}
		res, after, err := a.execJob(context.Background(), proto.Job{Type: proto.JobPatch, Params: []byte(`{"mode":"all","reboot":"` + c.policy + `"}`)}, io.Discard)
		if err != nil || string(res) != c.want || (after != nil) != (c.want == `{"reboot":true}`) {
			t.Errorf("%s, required %v: %s, reboots %v, %v", c.policy, c.required, res, after != nil, err)
		}
	}
}
