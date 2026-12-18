package main

import (
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
)

// A managed connector with no identity starts without the SDK's pairing
// hold, so a restart after the installer registered its token enrolls at
// once; no state directory, no change.
func TestClearEnrollmentHold(t *testing.T) {
	dir := t.TempDir()
	store := identity.NewStore(dir)
	if err := store.SaveHold(&identity.Hold{Until: time.Now().Add(6 * time.Hour), Reason: "refused", Inputs: "x", Stops: 5}); err != nil {
		t.Fatal(err)
	}
	clearEnrollmentHold(dir)
	if h, err := store.LoadHold(); err != nil || h != nil {
		t.Fatalf("hold kept: %+v %v", h, err)
	}
	clearEnrollmentHold("") // no state directory: nothing to do, no panic
}
