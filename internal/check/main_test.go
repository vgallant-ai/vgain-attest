package check

import (
	"io"
	"os"
	"testing"

	"github.com/google/logger"
)

func TestMain(m *testing.M) {
	logger.Init("vgain-attest-test", false, false, io.Discard)
	os.Exit(m.Run())
}
