package repair_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

// Exercise a historical range against a real module, without installing that
// module into the controller, requiring network access, or proposing a live PR.
func TestOfflineCryptoUpgrade(t *testing.T) {
	image := os.Getenv("CIPHERMEND_PROXY_IMAGE")
	if image == "" {
		t.Skip("set CIPHERMEND_PROXY_IMAGE to the output of sh docs/examples/build-proxy.sh")
	}
	root := t.TempDir()
	for path, content := range map[string]string{
		"go.mod": goManifest,
		"go.sum": `golang.org/x/crypto v0.30.0 h1:RwoQn3GkWiMkzlX562cLB7OxWvjH1L8xutO2WoJcRoY=
golang.org/x/crypto v0.30.0/go.mod h1:kDsLvtWBEx7MV9tJOj9bnXsPbxwJQ6csT/x4KIN4Ssk=
`,
		"service.go": `package service
import "golang.org/x/crypto/ssh"
func Name() string { return ssh.KeyAlgoED25519 }
`,
		"service_test.go": `package service
import "testing"
func TestName(t *testing.T) { if Name() != "ssh-ed25519" { t.Fatal("unexpected key type") } }
`,
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := inventory.Scan(t.Context(), root, inventory.Options{Catalog: []byte(goAdvisories)})
	if err != nil {
		t.Fatal(err)
	}
	c := config.Defaults()
	plans, err := repair.Plan(root, c, &r, nil)
	if err != nil || len(plans) != 1 || len(plans[0].Related) != 1 {
		t.Fatal("missing grouped plan", err, r.Gaps)
	}
	p := plans[0]
	j := p.Job(1, strings.Repeat("f", 40), image, c)
	result, err := worker.Run(t.Context(), root, j)
	if err != nil || !p.Verified(j, result) || !strings.Contains(string(result.Files["go.sum"]), "golang.org/x/crypto v0.35.0 h1:b15kiHdrGCHrP6LvwaQ3c03kgNhhiMgvlhxHQhmg2Xs=") {
		t.Fatal("offline validation failed", err, result.Summary)
	}
}
