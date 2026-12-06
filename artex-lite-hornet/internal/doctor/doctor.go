// Package doctor finds the optional external tools and browsers ARTEX Lite can
// use. It only looks them up; it never downloads or runs anything.
package doctor

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Tool is one optional external program.
type Tool struct {
	Name    string
	Purpose string
	Path    string // "" when not found
	Warning string // set when the program found is probably not the tool meant
}

// OptionalTools are the programs Lite has manifests for (step 5 of the plan).
var OptionalTools = []Tool{
	{Name: "nmap", Purpose: "port and service discovery"},
	{Name: "httpx", Purpose: "HTTP probing"},
	{Name: "nuclei", Purpose: "template-based checks"},
	{Name: "ffuf", Purpose: "content discovery"},
	{Name: "subfinder", Purpose: "passive subdomain discovery"},
}

// FindTools returns OptionalTools with Path filled in where found on PATH.
func FindTools() []Tool {
	out := make([]Tool, len(OptionalTools))
	for i, t := range OptionalTools {
		if p, err := exec.LookPath(t.Name); err == nil {
			t.Path = p
			if t.Name == "httpx" && PythonScript(p) {
				t.Warning = "this is the Python httpx client, not ProjectDiscovery httpx; install ProjectDiscovery's and put it first on PATH, or leave conda inactive"
			}
		}
		out[i] = t
	}
	return out
}

// PythonScript reports whether path is a Python console script: a text file
// whose first line names python, or a Windows launcher (pip/conda) with an
// embedded __main__.py.
func PythonScript(path string) bool {
	if b, err := os.ReadFile(path); err == nil && len(b) < 4<<20 {
		first, _, _ := strings.Cut(string(b[:min(len(b), 256)]), "\n")
		if strings.HasPrefix(first, "#!") && strings.Contains(first, "python") {
			return true
		}
		if strings.Contains(string(b), "__main__.py") {
			return true
		}
	}
	return false
}

// FindBrowser returns the path of an installed Chrome or Edge, or "".
// The CDP browser tool drives this browser with its own profile.
func FindBrowser() string {
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge", "microsoft-edge"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")} {
			if base == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
				filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
		}
	case "darwin":
		candidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}
