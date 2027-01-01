package usage

import (
	"context"
	"testing"
	"time"
)

func TestAReportDoesNotWaitBehindAWrite(t *testing.T) {
	r := New(nil, Options{})
	r.writing.Lock()
	defer r.writing.Unlock()

	done := make(chan error, 1)
	go func() { done <- r.flushIfIdle(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("waited for the write already going")
	}
}
