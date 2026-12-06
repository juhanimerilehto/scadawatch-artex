package cmdpolicy

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
)

type resolver map[string]string

func (r resolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, errors.New("no such host")
}

func TestPolicy(t *testing.T) {
	gate, err := scope.New(scope.Spec{
		Mode:    scope.ModeLab,
		Include: []string{"192.168.56.0/24", "juice.lab", "127.0.0.1"},
		Exclude: []string{"192.168.56.1"},
	}, resolver{"juice.lab": "192.168.56.10", "outside.example.com": "93.184.216.34"})
	if err != nil {
		t.Fatal(err)
	}
	p := New(gate, []string{"mytool"})
	ctx := context.Background()

	cases := []struct {
		argv  []string
		allow bool
		want  string
	}{
		{[]string{"nmap", "-sV", "-p", "80,443", "192.168.56.10"}, true, ""},
		{[]string{"nmap", "-sn", "192.168.56.128/25"}, true, ""},
		{[]string{"/usr/bin/curl", "-s", "http://juice.lab:3000/rest/products"}, true, ""},
		{[]string{"nuclei", "-u", "http://127.0.0.1:3000", "-o", "out.json"}, true, ""},
		{[]string{"ffuf", "-u", "http://juice.lab/FUZZ", "-w", "words.txt"}, true, ""},
		{[]string{"mytool", "--target=192.168.56.20"}, true, ""},
		{[]string{"C:\\Tools\\nmap.exe", "192.168.56.10"}, true, ""},

		{[]string{"bash", "-c", "curl http://juice.lab"}, false, "deny list"},
		{[]string{"powershell.exe", "-c", "iwr x"}, false, "deny list"},
		{[]string{"python3", "exploit.py"}, false, "deny list"},
		{[]string{"rm", "-rf", "/"}, false, "deny list"},
		{[]string{"xargs", "curl"}, false, "deny list"},
		{[]string{"hydra", "-l", "admin", "192.168.56.10", "ssh"}, false, "deny list"},
		{[]string{"masscan", "192.168.56.0/24"}, false, "deny list"},
		{[]string{"mkfs.ext4", "/dev/sda1"}, false, "deny list"},
		{[]string{"unknowntool", "x"}, false, "not on the allow list"},
		{[]string{"./run.sh"}, false, "script files"},

		{[]string{"nmap", "10.0.0.5"}, false, "outside every included range"},
		{[]string{"nmap", "192.168.56.1"}, false, "exclude rule"},
		{[]string{"nmap", "10.0.0.0/8"}, false, "not inside any included range"},
		{[]string{"nmap", "192.168.0.0/16"}, false, "overlaps an exclude rule"},
		{[]string{"nmap", "192.168.56.0/24"}, false, "overlaps an exclude rule"},
		{[]string{"nmap", "192.168.56.1-50"}, false, "CIDR"},
		{[]string{"nmap", "-iL", "targets.txt"}, false, "cannot be checked"},
		{[]string{"nmap", "-iR", "100"}, false, "cannot be checked"},
		{[]string{"nuclei", "-list=hosts.txt"}, false, "cannot be checked"},
		{[]string{"curl", "-s", "-L", "http://juice.lab/"}, true, ""},
		{[]string{"httpx", "-l", "hosts.txt"}, false, "cannot be checked"},
		{[]string{"curl", "https://outside.example.com/"}, false, "lab mode"},
		{[]string{"curl", "--url=http://169.254.169.254/latest/"}, false, ""},
		{[]string{"curl", "outside.example.com"}, false, "lab mode"},
		{[]string{"nmap", "-p", "22", "192.168.56.10,10.0.0.9"}, false, "outside every included range"},
		{[]string{"curl", "http://2130706433/"}, false, "non-standard"},

		// files stay in the workspace
		{[]string{"curl", "-s", "http://juice.lab/main.js", "-o", "main.js"}, true, ""},
		{[]string{"curl", "-s", "http://juice.lab/main.js", "-o", "/tmp/main.js"}, false, "absolute paths"},
		{[]string{"curl", "-s", "http://juice.lab/", "--output=/etc/cron.d/x"}, false, "absolute paths"},
		{[]string{"curl", "-s", "http://juice.lab/", "-D", "C:\\Windows\\x.txt"}, false, "drive paths"},
		{[]string{"wget", "-O", "~/x", "http://juice.lab/"}, false, "absolute paths"},
		{[]string{"nmap", "-oN", "../../scan.txt", "192.168.56.10"}, false, `".."`},
		{[]string{"nuclei", "-u", "http://juice.lab", "-o", "\\\\server\\share\\x"}, false, "absolute paths"},
		{[]string{"curl", "-s", "-o", "-", "http://juice.lab/"}, true, ""},
		{[]string{"cat", "../../.ssh/id_rsa"}, false, `".."`},
		{[]string{"ffuf", "-u", "http://juice.lab/FUZZ", "-w", "/usr/share/wordlists/common.txt"}, true, ""},
		{[]string{"curl", "http://juice.lab/ftp/../package.json"}, true, ""}, // a URL path, not a file
	}
	for _, c := range cases {
		v := p.Check(ctx, c.argv)
		if v.Allowed != c.allow || !strings.Contains(v.Reason, c.want) {
			t.Errorf("Check(%q) = %+v, want allow=%v with reason containing %q", c.argv, v, c.allow, c.want)
		}
	}
}

func TestBuiltinDenyBeatsOperatorAllow(t *testing.T) {
	gate, _ := scope.New(scope.Spec{Mode: scope.ModeLab, Include: []string{"127.0.0.1"}}, resolver{})
	p := New(gate, []string{"bash", "rm"})
	for _, prog := range []string{"bash", "rm"} {
		if v := p.Check(context.Background(), []string{prog}); v.Allowed {
			t.Errorf("%s allowed after the operator added it", prog)
		}
	}
}
