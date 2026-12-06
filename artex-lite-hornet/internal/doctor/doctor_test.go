package doctor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPythonScript(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(content), 0o755)
		return p
	}
	if !PythonScript(write("httpx-shebang", "#!/opt/conda/bin/python3\nimport httpx\n")) {
		t.Error("shebang script not detected")
	}
	if !PythonScript(write("httpx-launcher.exe", "MZ\x90\x00...PK\x03\x04__main__.py...")) {
		t.Error("Windows launcher not detected")
	}
	native := filepath.Join(t.TempDir(), "httpx")
	os.WriteFile(native, []byte("\x7fELF\x02\x01\x01 Go build ID"), 0o755)
	if PythonScript(native) {
		t.Error("a native binary was taken for a Python script")
	}
}
