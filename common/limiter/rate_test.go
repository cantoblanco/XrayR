package limiter

import (
	"context"
	"errors"
	"golang.org/x/time/rate"
	"testing"
)

func TestOversizeRespectsCancellation(t *testing.T) {
	c, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(throttle(c, rate.NewLimiter(1, 1), 16), context.Canceled) {
		t.Fatal("oversized write bypassed cancellation")
	}
}
func TestAliveSnapshot(t *testing.T) {
	var i InboundInfo
	m := map[int]int{1: 2}
	i.SetAliveList(m)
	m[1] = 7
	if i.aliveCount(1) != 2 {
		t.Fatal("shared mutable panel state")
	}
}
