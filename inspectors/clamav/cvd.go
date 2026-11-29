package clamav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/canonical/fetch-service/inspectors/common"
)

const maxCVDSize = 512 << 20

// CVDInspector verifies signed ClamAV virus database archives.
type CVDInspector struct{}

func (CVDInspector) ID() string { return "clamav.cvd" }

func cvdName(u *url.URL) string {
	if u.Scheme != "https" || u.User != nil ||
		(!strings.EqualFold(u.Host, "database.clamav.net") && !strings.EqualFold(u.Host, "database.clamav.net:443")) {
		return ""
	}
	switch u.EscapedPath() {
	case "/main.cvd", "/daily.cvd", "/bytecode.cvd":
		return u.Path[1:]
	}
	return ""
}

func (ins CVDInspector) InspectRequest(a common.RequestArtifact) error {
	r := a.HTTPRequest()
	if r != nil && r.URL != nil && r.Method == http.MethodGet {
		if name := cvdName(r.URL); name != "" {
			a.SetRequestPending(ins, "official ClamAV database URL").Annotate(common.Annotation{"database": name})
		}
	}
	return nil
}

func (ins CVDInspector) InspectArtifact(f common.ArtifactReader, a common.ResponseArtifact) error {
	if !a.InspectorRequestOpinionPending(ins) {
		return nil
	}
	name, _ := a.RequestStringAnnotation(ins.ID(), "database")
	if name != "main.cvd" && name != "daily.cvd" && name != "bytecode.cvd" {
		return errors.New("missing ClamAV database name")
	}
	if f.Len() <= 512 || f.Len() > maxCVDSize {
		a.SetResponseRejected(ins, "invalid ClamAV database size", common.NoMetadata)
		return nil
	}

	// Use a private directory and a .cvd suffix so sigtool always takes the
	// signed archive path, regardless of the artifact's spool filename.
	dir, err := os.MkdirTemp("", "fetch-clamav-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file, err := os.Create(filepath.Join(dir, "database.cvd"))
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(file, f)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tool := "sigtool"
	if snap := os.Getenv("SNAP"); snap != "" {
		tool = filepath.Join(snap, "usr", "bin", tool)
	}
	cmd := exec.CommandContext(ctx, tool, "--info", file.Name())
	// ClamAV 1.5+ expects a certificate directory even when verifying the
	// embedded signature. This inspector does not consume detached signatures.
	cmd.Env = append(cmd.Environ(), "CVD_CERTS_DIR="+dir)
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return fmt.Errorf("ClamAV database verification: %w", ctx.Err())
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			a.SetResponseRejected(ins, "ClamAV database signature verification failed", common.NoMetadata)
			return nil
		}
		return fmt.Errorf("run sigtool: %w", err)
	}

	var version string
	var verified bool
	for line := range strings.SplitSeq(string(out), "\n") {
		if value, ok := strings.CutPrefix(line, "Version: "); ok {
			version = value
		}
		verified = verified || line == "Verification OK."
	}
	if _, err := strconv.ParseUint(version, 10, 32); !verified || err != nil {
		a.SetResponseRejected(ins, "sigtool did not confirm a verified ClamAV database", common.NoMetadata)
		return nil
	}

	a.SetResponseApproved(ins, "verified ClamAV database signature", common.ArtifactMetadata{
		Type:        "application/x-clamav-cvd",
		Name:        name,
		Version:     version,
		Description: "ClamAV virus database",
	})
	return nil
}
