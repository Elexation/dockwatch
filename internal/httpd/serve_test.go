package httpd

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestWaitClosedHoldsUntilDrained(t *testing.T) {
	// A bind or serve failure returns at once: no shutdown is running to wait for.
	bindErr := errors.New("bind: address already in use")
	if err := waitClosed(bindErr, make(chan struct{})); err != bindErr {
		t.Errorf("waitClosed(bind error) = %v, want it passed through", err)
	}

	drained := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- waitClosed(http.ErrServerClosed, drained) }()
	select {
	case <-done:
		t.Fatal("waitClosed returned while the drain was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(drained)
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("waitClosed after drain = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitClosed did not return after the drain finished")
	}
}
