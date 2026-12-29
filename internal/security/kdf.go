package security

import (
	"context"
	"time"
)

// Deriving a paste key takes 64 MB, so only a few may run at once.
const (
	maxParallelKDF = 4
	kdfQueueTime   = 10 * time.Second
)

var kdfSlots = make(chan struct{}, maxParallelKDF)

// AcquireKDF waits for a free slot. It reports false when none became free in time;
// otherwise release must be called when the work is done.
func AcquireKDF(ctx context.Context) (release func(), ok bool) {
	timer := time.NewTimer(kdfQueueTime)
	defer timer.Stop()
	select {
	case kdfSlots <- struct{}{}:
		return func() { <-kdfSlots }, true
	case <-ctx.Done():
	case <-timer.C:
	}
	return nil, false
}
