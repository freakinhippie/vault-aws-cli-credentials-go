//go:build integration

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// credentialProcessOutput keeps stderr diagnostics (including go run's module
// downloads on a cold cache) out of the credential_process JSON on stdout.
// Failed commands retain their stderr and exit error for troubleshooting.
func credentialProcessOutput(cmd *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%w\nstderr: %s", err, stderr.String())
	}
	return out, nil
}

const testCredentialDocument = `{"Version":1,"AccessKeyId":"TEST_ACCESS","SecretAccessKey":"TEST_SECRET"}`
const testDownloadDiagnostic = "go: downloading example.invalid/cold-cache-dependency v1.0.0"

func TestCredentialProcessOutputHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	if mode != "stdout_only" {
		fmt.Fprintln(os.Stderr, testDownloadDiagnostic)
	}
	if mode == "invalid_stdout" {
		fmt.Fprintln(os.Stdout, "invalid credential document")
	} else {
		fmt.Fprintln(os.Stdout, testCredentialDocument)
	}
	if mode == "failure" {
		os.Exit(23)
	}
	os.Exit(0)
}

func TestCredentialProcessOutputSeparatesDiagnostics(t *testing.T) {
	t.Parallel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stdout_only", "stderr_before_json", "failure", "invalid_stdout"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestCredentialProcessOutputHelper$", "--", mode)
			out, err := credentialProcessOutput(cmd)
			if mode == "failure" {
				var exitError *exec.ExitError
				if !errors.As(err, &exitError) || exitError.ExitCode() != 23 || !strings.Contains(err.Error(), testDownloadDiagnostic) {
					t.Fatalf("expected exit status and stderr diagnostics, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("run credential process: %v", err)
			}
			if strings.Contains(string(out), testDownloadDiagnostic) {
				t.Fatalf("stderr contaminated credential stdout: %s", out)
			}
			var payload struct{ Version int }
			decodeErr := json.Unmarshal(out, &payload)
			if mode == "invalid_stdout" {
				if decodeErr == nil {
					t.Fatal("malformed stdout must remain invalid JSON")
				}
			} else if decodeErr != nil || payload.Version != 1 {
				t.Fatalf("invalid credential stdout: %s (error: %v)", out, decodeErr)
			}
		})
	}
}
