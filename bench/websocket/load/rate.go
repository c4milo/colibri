// The ladder of bench/run.sh --websocket --latency (design §8 step 131): the load at fixed
// rates, with each echo timed from the instant that its message was planned for.
//
//	websocket-load -url ws://127.0.0.1:18480/echo -connections 8 -in-flight 64 -bytes 64 -rates 20000,40000 -seconds 5s [-pid <server>]
//
// A step sends rate*seconds messages, message j at j/rate seconds after the step's start, on
// connection j modulo the connections. -in-flight is each connection's window: a message that
// finds the window full at its instant waits for an echo, and still counts from that instant.
// So a server that falls behind shows the wait in its latency, as a request that an open-loop
// client sends does. A step sends nothing after its time: a message that still waits then is
// planned and not sent. The step then reads the echoes of the messages on their way.
//
// Each of -workers threads owns a share of the connections. It sends what is due and reads what
// arrived, in turns, with no wait between two turns. So the turn that first finds a message due
// finds it late by the tool's own work alone, and a message that has no space at that turn waits
// for the server. The step names the side that was the limit with the shares and the order of
// paila's design §9 (github.com/c4milo/paila), which loads the HTTP servers of
// bench/run_latency.sh:
//
//   - late: of the messages that a turn found due, the share that it first found lateFrom late
//     or more. From lateShareMax, the tool was the limit.
//   - waited: of the planned messages, the share that had no space at that turn, or that no turn
//     found due. From waitedShareMax, and with the tool not the limit, the server was.
//
// paila reads its late share from the sends that found space. This tool reads it from each
// message, with space or without: once a window stays full, a few sends find space, and their
// share says nothing of the tool.
//
// The tool prints one line of JSON for each step, with its echoes counted by their time in the
// bins of histogram.go. With -pid it reads the CPU time of that process's threads from /proc
// before the step and after it, and gives their share of the step's time.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// A send that leaves this late or more, with space in its window, is late by the tool's own
	// work: paila's tool_lateness_ns_max.
	lateFrom = 100 * time.Microsecond
	// The shares from which a step names the tool, or the server, the limit: paila's
	// tool_late_share_max and server_waited_share_max.
	lateShareMax   = 0.1
	waitedShareMax = 0.1
	// The rates of a ladder at most, and the highest rate, which keeps a planned instant's
	// product inside 64 bits.
	ladderRatesMax = 32
	ladderRateMax  = 10_000_000

	nanosecondsPerSecond      = 1_000_000_000
	nanosecondsPerMicrosecond = 1000.0
)

// How long a step waits, after its time, for the echoes of the messages on their way. A test
// shortens it.
var ladderDrainWait = 5 * time.Second

// The rates of -rates: none for an empty text, else whole numbers that rise.
func ladderRates(text string, run *options) ([]int, error) {
	if text == "" {
		return nil, nil
	}
	fields := strings.Split(text, ",")
	if len(fields) > ladderRatesMax || run.seconds <= 0 || run.workers < 1 || run.workers > run.connections {
		return nil, fmt.Errorf("-rates takes %d rates at most, -seconds, and -workers from 1 to -connections", ladderRatesMax)
	}
	rates := make([]int, 0, len(fields))
	for _, field := range fields {
		rate, err := strconv.Atoi(field)
		if err != nil || rate < 1 || rate > ladderRateMax || (len(rates) > 0 && rate <= rates[len(rates)-1]) {
			return nil, fmt.Errorf("-rates names %q: each rate is a whole number from 1 to %d, higher than the one before", field, ladderRateMax)
		}
		rates = append(rates, rate)
	}
	return rates, nil
}

// What one worker counted in one step.
type tally struct {
	// The time from each echo's planned instant to its read, and the lateness of each message
	// at the turn that first found it due.
	latency, own histogram
	sent, echoed int
	// The echoes read inside the step's time.
	inTime int
	// The messages that left at the turn that first found them due, and the messages that
	// such a turn found lateFrom late or more.
	free, late int
}

func (t *tally) merge(other *tally) {
	t.latency.merge(&other.latency)
	t.own.merge(&other.own)
	t.sent += other.sent
	t.echoed += other.echoed
	t.inTime += other.inTime
	t.free += other.free
	t.late += other.late
}

// One connection of a ladder, with its plan of the step and the messages on their way.
type paced struct {
	c  *connection
	fd int
	// The step's plan: the connection's message k leaves (k*stride+first)/rate seconds after
	// the step's start.
	rate, stride, first int64
	// The messages of the plan, the ones sent, and the ones that a turn has found due.
	planned, next, seen int
	// The planned instants of the messages on their way, oldest first, in a ring as long as
	// the window.
	instants    []int64
	head, count int
	// The bytes of frames that the socket has not taken yet.
	pending []byte
	buffer  []byte
	held    int
}

// Sets the connection's plan of a step of `total` messages at `rate`, of which it takes each
// one whose number is `first` modulo `stride`.
func (p *paced) plan(rate, total, stride, first int) {
	p.rate, p.stride, p.first = int64(rate), int64(stride), int64(first)
	p.planned, p.next, p.seen = 0, 0, 0
	if total > first {
		p.planned = (total-first-1)/stride + 1
	}
}

// The planned instant of the connection's message k, in nanoseconds from the step's start.
func (p *paced) instant(k int) int64 {
	return (int64(k)*p.stride + p.first) * nanosecondsPerSecond / p.rate
}

// The messages of the plan whose instant is `now` or before.
func (p *paced) dueBy(now int64) int {
	number := now * p.rate / nanosecondsPerSecond
	if now < 0 || number < p.first {
		return 0
	}
	return min(int((number-p.first)/p.stride)+1, p.planned)
}

// Counts the lateness of each message up to `due` that this turn, at `now`, is the first to
// find due.
func (p *paced) find(now int64, due int, t *tally) {
	for k := p.seen; k < due; k++ {
		lateness := now - p.instant(k)
		t.own.add(lateness)
		if lateness >= int64(lateFrom) {
			t.late++
		}
	}
	p.seen = max(p.seen, due)
}

// Sends the messages that are due at `now` and that the window has space for.
func (p *paced) send(now int64, t *tally) error {
	if err := p.flush(); err != nil {
		return err
	}
	// The messages from here on had no turn before this one.
	first := p.seen
	p.find(now, p.dueBy(now), t)
	count := min(p.seen-p.next, len(p.instants)-p.count)
	if count <= 0 || len(p.pending) > 0 {
		return nil
	}
	for index := range count {
		p.instants[(p.head+p.count+index)%len(p.instants)] = p.instant(p.next + index)
	}
	// A message that leaves at the turn that first found it due had space: it did not wait.
	t.free += max(p.next+count-first, 0)
	p.count += count
	p.next += count
	t.sent += count
	p.pending = p.c.batch[:count*p.c.frameLen]
	return p.flush()
}

// Gives the socket the pending bytes that it takes now, without a wait.
func (p *paced) flush() error {
	if len(p.pending) == 0 {
		return nil
	}
	written, err := syscall.Write(p.fd, p.pending)
	if err == syscall.EAGAIN || err == syscall.EINTR {
		return nil
	}
	if err != nil {
		return err
	}
	p.pending = p.pending[written:]
	return nil
}

// Reads the bytes that arrived, without a wait, and counts each echo among them from its
// planned instant to the instant of `clock` after the read.
func (p *paced) receive(clock func() int64, end int64, t *tally) error {
	if p.held == len(p.buffer) {
		return errors.New("a frame longer than the read buffer")
	}
	count, err := syscall.Read(p.fd, p.buffer[p.held:])
	if err == syscall.EAGAIN || err == syscall.EINTR {
		return nil
	}
	if err != nil {
		return err
	}
	if count == 0 {
		return io.ErrUnexpectedEOF
	}
	now := clock()
	before := p.c.echoed
	rest, err := p.c.frames(p.buffer[:p.held+count])
	if err != nil {
		return err
	}
	p.held = copy(p.buffer, rest)
	echoes := p.c.echoed - before
	if echoes > p.count {
		return errors.New("an echo of no message on its way")
	}
	for range echoes {
		t.latency.add(now - p.instants[p.head])
		p.head = (p.head + 1) % len(p.instants)
	}
	p.count -= echoes
	t.echoed += echoes
	if now <= end {
		t.inTime += echoes
	}
	return nil
}

// One worker's part of a step: it sends what is due on each of its connections and reads what
// arrived, in turns, until the step's time `end` is over and no message is on its way.
func work(connections []*paced, start time.Time, end int64, t *tally) error {
	clock := func() int64 { return time.Since(start).Nanoseconds() }
	for {
		now, waiting := clock(), 0
		for _, p := range connections {
			var err error
			if now < end {
				err = p.send(clock(), t)
			} else {
				err = p.flush()
			}
			if err == nil {
				err = p.receive(clock, end, t)
			}
			if err != nil {
				return err
			}
			waiting += p.count
		}
		if now >= end && waiting == 0 {
			return nil
		}
		if now >= end+int64(ladderDrainWait) {
			return fmt.Errorf("%d messages had no echo %s after the step's time", waiting, ladderDrainWait)
		}
	}
}

// The side that was the limit of a step, by its two shares.
func limitOf(late, waited float64) string {
	switch {
	case late >= lateShareMax:
		return "tool"
	case waited >= waitedShareMax:
		return "server"
	}
	return "none"
}

// The nanoseconds that the threads of a process have run, from the first field of each
// thread's schedstat, as bench/run.sh reads them.
func cpuNanoseconds(pid int) (int64, error) {
	paths, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/schedstat", pid))
	if err != nil || len(paths) == 0 {
		return 0, fmt.Errorf("-pid %d names no process with threads in /proc", pid)
	}
	total := int64(0)
	for _, path := range paths {
		text, err := os.ReadFile(path)
		if err != nil {
			// A thread that ended between the list and the read.
			continue
		}
		ran, err := strconv.ParseInt(strings.Fields(string(text))[0], 10, 64)
		if err != nil {
			return 0, err
		}
		total += ran
	}
	return total, nil
}

// The times of a step's echoes, in microseconds.
type spread struct {
	P50  float64 `json:"p50"`
	P99  float64 `json:"p99"`
	P999 float64 `json:"p99.9"`
	Max  float64 `json:"max"`
}

// One step's line of JSON.
type result struct {
	Rate    int     `json:"rate"`
	Seconds float64 `json:"seconds"`
	Planned int     `json:"planned"`
	Sent    int     `json:"sent"`
	Echoed  int     `json:"echoed"`
	// The echoes a second that the step read inside its time.
	Reached float64 `json:"reached"`
	Latency spread  `json:"latency_us"`
	// The echoes by their time, in the bins of histogram.go.
	Bins binned `json:"latency_bins"`
	// The p99.9 of each message's lateness at the turn that first found it due, in
	// microseconds.
	OwnLateness float64 `json:"own_lateness_p99.9_us"`
	Late        float64 `json:"late_share"`
	Waited      float64 `json:"waited_share"`
	Limit       string  `json:"limit"`
	// The share of the step's time that the server's threads ran, with -pid.
	Busy *float64 `json:"server_busy,omitempty"`
}

func share(part, whole int) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) / float64(whole)
}

// The line of a step that planned `planned` messages at `rate`, from what its workers counted.
func resultOf(rate int, seconds time.Duration, planned int, t *tally) result {
	late, waited := share(t.late, int(t.own.total)), share(planned-t.free, planned)
	return result{
		Rate: rate, Seconds: seconds.Seconds(), Planned: planned, Sent: t.sent, Echoed: t.echoed,
		Reached: float64(t.inTime) / seconds.Seconds(),
		Latency: spread{P50: t.latency.percentile(0.5), P99: t.latency.percentile(0.99), P999: t.latency.percentile(0.999),
			Max: float64(t.latency.max) / nanosecondsPerMicrosecond},
		Bins:        t.latency.bins(),
		OwnLateness: t.own.percentile(0.999), Late: late, Waited: waited, Limit: limitOf(late, waited),
	}
}

// Runs one step at `rate` on the connections, each worker on a thread of its own.
func step(run *options, connections []*paced, rate int) (result, error) {
	planned := int(float64(rate) * run.seconds.Seconds())
	for index, p := range connections {
		p.plan(rate, planned, len(connections), index)
	}
	ranBefore := int64(0)
	if run.pid != 0 {
		var err error
		if ranBefore, err = cpuNanoseconds(run.pid); err != nil {
			return result{}, err
		}
	}
	tallies, failures := make([]tally, run.workers), make([]error, run.workers)
	var group sync.WaitGroup
	start := time.Now()
	for worker := range run.workers {
		var own []*paced
		for index := worker; index < len(connections); index += run.workers {
			own = append(own, connections[index])
		}
		group.Add(1)
		go func() {
			defer group.Done()
			runtime.LockOSThread()
			failures[worker] = work(own, start, run.seconds.Nanoseconds(), &tallies[worker])
		}()
	}
	group.Wait()
	wall := time.Since(start)
	var whole tally
	for worker := range tallies {
		if failures[worker] != nil {
			return result{}, failures[worker]
		}
		whole.merge(&tallies[worker])
	}
	line := resultOf(rate, run.seconds, planned, &whole)
	if run.pid != 0 {
		ranAfter, err := cpuNanoseconds(run.pid)
		if err != nil {
			return result{}, err
		}
		busy := float64(ranAfter-ranBefore) / float64(wall.Nanoseconds())
		line.Busy = &busy
	}
	return line, nil
}

// The connections of a ladder: each one's socket, its window's ring and its read buffer.
func pace(connections []*connection) ([]*paced, error) {
	all := make([]*paced, 0, len(connections))
	for _, c := range connections {
		socket, ok := c.conn.(syscall.Conn)
		if !ok {
			return nil, errors.New("a connection with no socket")
		}
		raw, err := socket.SyscallConn()
		if err != nil {
			return nil, err
		}
		p := &paced{c: c, instants: make([]int64, c.run.inFlight), buffer: make([]byte, 2*len(c.message)+readSpare)}
		// The socket stays open until the ladder ends, so its number stays the connection's.
		if err = raw.Control(func(fd uintptr) { p.fd = int(fd) }); err != nil {
			return nil, err
		}
		all = append(all, p)
	}
	return all, nil
}

// Runs each step of the ladder on connections that it opens once, and writes the settings and
// one line of JSON for each step. It returns the exit status: 0 when each step ran and read
// the echo of each message that it sent.
func ladder(run *options, out io.Writer) int {
	connections, err := connect(run)
	var all []*paced
	if err == nil {
		all, err = pace(connections)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "websocket-load:", err)
		return 1
	}
	fmt.Fprintln(out, settings(run))
	for _, rate := range run.rates {
		line, err := step(run, all, rate)
		if err != nil {
			fmt.Fprintf(os.Stderr, "websocket-load: at %d messages a second: %v\n", rate, err)
			return 1
		}
		text, _ := json.Marshal(line)
		fmt.Fprintln(out, string(text))
	}
	for _, c := range connections {
		c.close()
	}
	return 0
}
