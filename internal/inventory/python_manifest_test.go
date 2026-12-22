package inventory

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPythonDependencyDeclarations(t *testing.T) {
	files := map[string]string{
		"requirements-dev.txt": "PyNaCl==1.6.2\n--index-url https://secret.invalid/\n-r other.txt\n",
		"requirements/ci.in":   "argon2_cffi==25.1.0\n",
		"pyproject.toml": `[project]
dependencies = ["bcrypt==5.0.0", "cryptography>=10", "private @ https://secret.invalid/", "example==3.0; os_name == 'nt'"]
[project.optional-dependencies]
tls = ["PyOpenSSL[docs]==25.0.0"]
[dependency-groups]
test = ["itsdangerous==2.2.0"]
[tool.poetry.dependencies]
python = "^3.13"
PyJWT = "2.10.1"
[tool.poetry.group.dev.dependencies]
passlib = "==1.7.4"
[tool.other.dependencies]
secret = "1.2.3"
`,
		"poetry.lock":  "[[package]]\nname='cryptography'\nversion='44.0.0'\n",
		"uv.lock":      "[[package]]\nname='pycryptodome'\nversion='3.22.0'\nsource={registry='https://secret.invalid'}\n[[package]]\nname='private'\nversion='3.0'\nsource={editable='.'}\n",
		"pylock.toml":  "[[packages]]\nname='PyCryptodomex'\nversion='3.22.0'\n",
		"Pipfile":      "[packages]\nJOSE='==1.0.0'\nunknown='*'\n",
		"Pipfile.lock": `{"_meta":{"token":"secret"},"default":{"PyCA":{"version":"==2.0.0"}},"develop":{"test":{"version":"==1.0","markers":"secret"}}}`,
	}
	root := t.TempDir()
	for file, data := range files {
		write(t, root, file, data)
	}
	cache := &SourceCache{}
	r := scan(t, root, Options{Cache: cache})
	expected := map[string]bool{"pynacl": true, "argon2-cffi": true, "bcrypt": true, "pyopenssl": true, "itsdangerous": true, "passlib": true, "pyjwt": true, "cryptography": false, "pycryptodome": false, "pycryptodomex": false, "jose": true, "pyca": false}
	for _, d := range r.Dependencies {
		direct, ok := expected[d.Name]
		if !ok || d.Ecosystem != "PyPI" || d.Resolved || d.Direct != direct || d.Version == "" || d.Version != d.Requirement || d.editable {
			t.Fatalf("unexpected declaration %+v", d)
		}
		delete(expected, d.Name)
	}
	if len(expected) != 0 || r.Coverage.Failed != 0 || len(r.Findings) > 0 {
		t.Fatalf("missing %v, coverage %+v", expected, r.Coverage)
	}
	data, err := json.Marshal(r)
	if err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "private") {
		t.Fatal("private source details leaked")
	}
	if got := scan(t, root, Options{Cache: cache}); !reflect.DeepEqual(r, got) {
		t.Fatal("nondeterministic declarations")
	}
}

func TestPythonManifestMalformedOrExcessive(t *testing.T) {
	for kind, data := range map[string]string{
		"Pipfile.lock":     `{"default":{"valid":{"version":"==1.0"}},"default":{}}`,
		"pyproject.toml":   "[project]\ndependencies=['pkg==1.0']\ndependencies=['other==1.0']\n",
		"poetry.lock":      "[[package]]\nname='pkg'\nversion='1.0'\n[[package]\n",
		"uv.lock":          "package=12",
		"pylock.toml":      "[packages]\nname='pkg'\n",
		"Pipfile":          "\x00",
		"requirements.txt": strings.Repeat("foo==1.0\n", maxEntries+1),
	} {
		r := Report{}
		if err := r.pythonManifest(kind, kind, []byte(data)); err == nil || len(r.Dependencies) > 0 {
			t.Fatalf("accepted partial %s", kind)
		}
	}
}
