package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The three lines of a timed run: the messages it sent, the echoes, and the rate.
func timedLines(t *testing.T, out string) (int, int, float64) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var planned, echoed, failed int
	var seconds, rate float64
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "websocket-load: ws://") {
		t.Fatalf("a timed run wrote %q", out)
	}
	if _, err := fmt.Sscanf(lines[1], "messages: %d planned, %d echoed, %d connections failed", &planned, &echoed, &failed); err != nil {
		t.Fatalf("line %q: %v", lines[1], err)
	}
	if _, err := fmt.Sscanf(lines[2], "finished in %fs, %f messages/s", &seconds, &rate); err != nil || seconds != 0.2 {
		t.Fatalf("line %q: %v", lines[2], err)
	}
	return planned, echoed, rate
}

func TestTimedRunCountsWhatItSent(t *testing.T) {
	cases := map[string]struct {
		server behavior
		run    options
	}{
		"small":      {behavior{}, options{connections: 3, inFlight: 4, bytes: 64}},
		"long":       {behavior{fragments: true}, options{connections: 2, inFlight: 2, bytes: 70000}},
		"compressed": {behavior{deflate: true}, options{connections: 2, inFlight: 4, bytes: 1024, deflate: true}},
	}
	for name, test := range cases {
		run := against(t, test.server, test.run)
		run.seconds = 200 * time.Millisecond
		var out bytes.Buffer
		started := time.Now()
		if status := timed(run, &out); status != 0 {
			t.Fatalf("%s: the run exited %d", name, status)
		}
		if took := time.Since(started); took < run.seconds {
			t.Fatalf("%s: the run took %s, under its time", name, took)
		}
		planned, echoed, rate := timedLines(t, out.String())
		// The rate counts the echoes inside the time, which are the messages sent at most.
		if planned < run.connections || echoed != planned || rate <= 0 || rate > float64(planned)/run.seconds.Seconds() {
			t.Fatalf("%s: %d planned, %d echoed, %v a second", name, planned, echoed, rate)
		}
	}
}

func TestTimedRunLeavesLateEchoesOutOfItsRate(t *testing.T) {
	// The server echoes one message each time the client sends nothing for holdWait, so the
	// two messages on their way at the end of the time are echoed after it.
	run := against(t, behavior{window: 1000}, options{connections: 1, inFlight: 2, bytes: 64})
	run.seconds = 200 * time.Millisecond
	count := loadFor(run)
	if len(count.failed) != 0 || count.sent < 3 || count.echoed != count.sent {
		t.Fatalf("the run: %+v", count)
	}
	if count.inTime >= count.echoed || count.inTime < 1 {
		t.Fatalf("%d of %d echoes count inside the time", count.inTime, count.echoed)
	}
	// One echo each holdWait at most: the run sent nothing after its time.
	if most := int(run.seconds/holdWait) + run.inFlight; count.sent > most {
		t.Fatalf("the run sent %d messages, more than %d", count.sent, most)
	}
}

func TestTimedRunFailsWhereAnEchoIsWrong(t *testing.T) {
	for name, server := range map[string]behavior{"a changed byte": {corrupt: true}, "an early close": {stopAfter: 3}} {
		run := against(t, server, options{connections: 1, inFlight: 2, bytes: 64})
		run.seconds = 200 * time.Millisecond
		var out bytes.Buffer
		if status := timed(run, &out); status != 1 {
			t.Fatalf("%s: the run exited %d", name, status)
		}
	}
}

func TestTimedRunThatSendsNothingFails(t *testing.T) {
	// A time that is over before the first send: the run sent no message, and a rate of none
	// is no measure.
	run := against(t, behavior{}, options{connections: 2, inFlight: 2, bytes: 64})
	run.seconds = time.Nanosecond
	var out bytes.Buffer
	if status := timed(run, &out); status != 1 {
		t.Fatalf("a run that sent nothing exited %d", status)
	}
	if !strings.Contains(out.String(), "messages: 0 planned, 0 echoed, 0 connections failed\n") {
		t.Fatalf("the run wrote %q", out.String())
	}
}
