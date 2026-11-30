//go:build !linux

package security

import (
	"log/slog"
	"runtime"
)

// ApplyLandlockSandbox is a no-op outside Linux, where Landlock LSM is unavailable.
func ApplyLandlockSandbox(storageDir string) error {
	slog.Debug("Landlock sandboxing skipped: OS is not Linux", "os", runtime.GOOS, "storage_dir", storageDir)
	return nil
}
