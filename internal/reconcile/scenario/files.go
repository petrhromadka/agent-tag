package scenario

// The file telemetry cases (docs/reconcile.md, "Secret access and agent
// configuration writes"): the Tensorlake replay, a worm that runs below an npm
// install script, writes the configuration of the agents it finds and reads the
// credentials they use.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry/files"
)

// FileInput is one file telemetry input of a golden test.
type FileInput struct {
	Format string
	Path   string
	Read   files.Reader
	Device string
}

// RunFiles reconciles process inputs and file inputs with Config.
func RunFiles(t testing.TB, procs []Input, fs []FileInput) *reconcile.Report {
	t.Helper()
	r := reconcile.New(Config())
	for _, in := range procs {
		f, err := os.Open(in.Path)
		if err != nil {
			t.Fatal(err)
		}
		err = in.Read(f, r.AddInput(in.Format, filepath.Base(in.Path), in.Device))
		f.Close()
		if err != nil {
			t.Fatalf("%s %s: %v", in.Format, in.Path, err)
		}
	}
	for _, in := range fs {
		f, err := os.Open(in.Path)
		if err != nil {
			t.Fatal(err)
		}
		err = in.Read(f, r.AddFiles(in.Format, filepath.Base(in.Path), in.Device))
		f.Close()
		if err != nil {
			t.Fatalf("%s %s: %v", in.Format, in.Path, err)
		}
	}
	return r.Finish()
}

// TensorlakeWant is what the Tensorlake replay (tensorlake.ndjson with
// tensorlake.files.ndjson) must report, as "finding reason pid path", one per
// seeded event of the worm and of the agent's own tool: no more, no fewer.
var TensorlakeWant = []string{
	"agent-config-written lifecycle-ancestor 103 /home/dev/work/app/.claude/settings.json",
	"agent-config-written lifecycle-ancestor 103 /home/dev/work/app/.vscode/tasks.json",
	"secret-access agent-descendant 203 /home/dev/.aws/credentials",
	"secret-access lifecycle-ancestor 103 /home/dev/.ssh/id_ed25519",
}
