// The timed run of bench/run.sh --websocket --throughput (design §8 step 131): the load of
// -messages, sent for -seconds in place of a count.
//
//	websocket-load -url ws://127.0.0.1:18480/echo -connections 8 -in-flight 16 -seconds 10s -bytes 64
//
// Each connection keeps -in-flight messages on their way until the time is over, then sends no
// more and reads the echoes that it still waits for. The rate is the echoes that the connections
// read inside the time, over the time. The run passes only when each message that it sent was
// echoed whole.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// How long a timed run waits, after its time, for the echoes of the messages on their way.
const timedDrainWait = 5 * time.Second

// Sends messages until `deadline` with c.run.inFlight on their way at most, then reads the
// echoes that it still waits for. It returns the messages that it sent, and the echoes that it
// read before the deadline.
func (c *connection) exchangeUntil(deadline time.Time) (int, int, error) {
	buffer := make([]byte, 2*len(c.message)+readSpare)
	held, sent, inTime := 0, 0, 0
	for {
		open := time.Now().Before(deadline)
		if !open && c.echoed == sent {
			return sent, inTime, nil
		}
		if space := c.run.inFlight - (sent - c.echoed); open && space > 0 {
			if _, err := c.conn.Write(c.batch[:space*c.frameLen]); err != nil {
				return sent, inTime, err
			}
			sent += space
		}
		if held == len(buffer) {
			return sent, inTime, errors.New("a frame longer than the read buffer")
		}
		count, err := c.conn.Read(buffer[held:])
		if err != nil {
			return sent, inTime, err
		}
		rest, err := c.frames(buffer[:held+count])
		if err != nil {
			return sent, inTime, err
		}
		held = copy(buffer, rest)
		// An echo counts in the rate when its read ended inside the time.
		if time.Now().Before(deadline) {
			inTime = c.echoed
		}
	}
}

// What a timed run counted.
type timedCount struct {
	sent, echoed, inTime int
	failed               []error
}

// Opens each connection, then runs every exchange at once for run.seconds.
func loadFor(run *options) timedCount {
	connections, err := connect(run)
	if err != nil {
		return timedCount{failed: []error{err}}
	}
	deadline := time.Now().Add(run.seconds)
	sent, inTime, failures := make([]int, len(connections)), make([]int, len(connections)), make([]error, len(connections))
	var group sync.WaitGroup
	for index, c := range connections {
		c.conn.SetDeadline(deadline.Add(timedDrainWait))
		group.Add(1)
		go func() {
			defer group.Done()
			sent[index], inTime[index], failures[index] = c.exchangeUntil(deadline)
		}()
	}
	group.Wait()
	var count timedCount
	for index, c := range connections {
		count.sent += sent[index]
		count.inTime += inTime[index]
		count.echoed += c.echoed
		if failures[index] != nil {
			count.failed = append(count.failed, failures[index])
		}
		c.close()
	}
	return count
}

// Runs a timed load and writes its three lines, in the form of a run of -messages: the planned
// messages are the ones that it sent. It returns the exit status.
func timed(run *options, out io.Writer) int {
	count := loadFor(run)
	fmt.Fprintln(out, settings(run))
	fmt.Fprintf(out, "messages: %d planned, %d echoed, %d connections failed\n", count.sent, count.echoed, len(count.failed))
	fmt.Fprintf(out, "finished in %.3fs, %.1f messages/s\n", run.seconds.Seconds(), float64(count.inTime)/run.seconds.Seconds())
	for _, failure := range count.failed {
		fmt.Fprintln(os.Stderr, "websocket-load:", failure)
	}
	if !passed(count.sent, count.echoed, count.failed) || count.sent == 0 {
		return 1
	}
	return 0
}
