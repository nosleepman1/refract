package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
)

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("version", stderr)
	asJSON := fs.Bool("json", false, "Emit JSON version metadata")
	if err := parseInterspersed(fs, args); err != nil {
		return ExitUsage
	}
	if *asJSON {
		b, _ := json.MarshalIndent(map[string]string{
			"version": Version,
			"commit":  Commit,
			"date":    Date,
			"go":      runtime.Version(),
			"os_arch": runtime.GOOS + "/" + runtime.GOARCH,
		}, "", "  ")
		_, _ = stdout.Write(append(b, '\n'))
		return ExitOK
	}
	fmt.Fprintf(stdout, "refract %s (commit=%s, date=%s, %s, %s/%s)\n",
		Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return ExitOK
}
