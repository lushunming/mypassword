package core

import (
	"sync/atomic"
	"time"
)

func NowMillis() int64 { return time.Now().UnixMilli() }

func NowSeconds() int64 { return time.Now().Unix() }

var previousID atomic.Int64

// NextID is the same monotonically increasing millisecond id the reference
// clients use for new items and history rows.
func NextID() int64 {
	for {
		current := previousID.Load()
		next := NowMillis()
		if next <= current {
			next = current + 1
		}
		if previousID.CompareAndSwap(current, next) {
			return next
		}
	}
}
