package clamav_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canonical/fetch-service/inspectors/clamav"
	"github.com/canonical/fetch-service/metadata"
)

func requestArtifact(t *testing.T, method, target string) *metadata.Artifact {
	t.Helper()
	a := metadata.NewArtifact()
	var err error
	a.Request, err = http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCVDInspectRequest(t *testing.T) {
	for _, tc := range []struct {
		method, target string
		wanted         bool
	}{
		{"GET", "https://database.clamav.net/main.cvd", true},
		{"GET", "https://DATABASE.CLAMAV.NET:443/daily.cvd", true},
		{"GET", "https://database.clamav.net/bytecode.cvd", true},
		{"GET", "http://database.clamav.net/main.cvd", false},
		{"GET", "https://database.clamav.net:8443/main.cvd", false},
		{"GET", "https://database.clamav.net.example.org/main.cvd", false},
		{"GET", "https://example.org/main.cvd", false},
		{"GET", "https://user@database.clamav.net/main.cvd", false},
		{"GET", "https://database.clamav.net/%6dain.cvd", false},
		{"GET", "https://database.clamav.net/daily-1.cdiff", false},
		{"GET", "https://database.clamav.net/daily.cvd.sign", false},
		{"GET", "https://database.clamav.net/daily.cld", false},
		{"POST", "https://database.clamav.net/main.cvd", false},
	} {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			a := requestArtifact(t, tc.method, tc.target)
			ins := clamav.CVDInspector{}
			if err := ins.InspectRequest(a); err != nil {
				t.Fatal(err)
			}
			if got := a.InspectorRequestOpinionPending(ins); got != tc.wanted {
				t.Fatalf("pending = %t, want %t", got, tc.wanted)
			}
		})
	}
}

func TestCVDInspectArtifact(t *testing.T) {
	for _, tc := range []struct {
		name, script                  string
		recognized, short             bool
		approved, rejected, wantError bool
	}{
		{name: "verified", script: "printf 'Version: 42\\nVerification OK.\\n'", recognized: true, approved: true},
		{name: "rejected by sigtool", script: "exit 1", recognized: true, rejected: true},
		{name: "unconfirmed signature", script: "printf 'Version: 42\\n'", recognized: true, rejected: true},
		{name: "invalid version", script: "printf 'Version: invalid\\nVerification OK.\\n'", recognized: true, rejected: true},
		{name: "short file", recognized: true, short: true, rejected: true},
		{name: "missing sigtool", recognized: true, wantError: true},
		{name: "unrelated artifact"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SNAP", "")
			dir := t.TempDir()
			t.Setenv("PATH", dir)
			if tc.script != "" {
				script := "#!/bin/sh\n[ \"$1\" = --info ] && [ -s \"$2\" ] || exit 2\n" + tc.script + "\n"
				if err := os.WriteFile(filepath.Join(dir, "sigtool"), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			target := "https://example.org/daily.cvd"
			if tc.recognized {
				target = "https://database.clamav.net/daily.cvd"
			}
			a := requestArtifact(t, http.MethodGet, target)
			ins := clamav.CVDInspector{}
			if err := ins.InspectRequest(a); err != nil {
				t.Fatal(err)
			}
			body := strings.Repeat("x", 513)
			if tc.short {
				body = "short"
			}
			err := ins.InspectArtifact(strings.NewReader(body), a)
			if (err != nil) != tc.wantError || a.ResponseApproved() != tc.approved || a.ResponseRejected() != tc.rejected {
				t.Fatalf("approved = %t, rejected = %t, error = %v", a.ResponseApproved(), a.ResponseRejected(), err)
			}
			if tc.approved && (a.Metadata.Name != "daily.cvd" || a.Metadata.Version != "42" || a.Metadata.Type != "application/x-clamav-cvd") {
				t.Fatalf("unexpected metadata: %+v", a.Metadata)
			}
		})
	}
}
