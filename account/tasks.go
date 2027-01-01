package account

import (
	"log/slog"
	"sync"
)

// maxTasks is the most mail jobs running at once, so a flood of requests can't
// pile up goroutines without bound.
const maxTasks = 16

// Tasks runs work after the response has gone, so that how long a request takes
// says nothing about what it found.
type Tasks struct {
	wg    sync.WaitGroup
	slots chan struct{}
}

func NewTasks() *Tasks { return &Tasks{slots: make(chan struct{}, maxTasks)} }

// Run starts f after the response, for another package's mail. It never blocks,
// and drops f if too many are already running.
func (t *Tasks) Run(f func()) { t.run(f) }

// run starts f, or drops it if too many are already running. It never blocks.
func (t *Tasks) run(f func()) {
	select {
	case t.slots <- struct{}{}:
	default:
		slog.Warn("mail dropped: too many being sent at once")
		return
	}
	t.wg.Add(1)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("mail task panicked", "panic", v)
			}
			<-t.slots
			t.wg.Done()
		}()
		f()
	}()
}

// Wait returns once everything started has finished.
func (t *Tasks) Wait() { t.wg.Wait() }
