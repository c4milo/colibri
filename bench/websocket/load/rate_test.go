package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPlanSpreadsAStepOverConnections(t *testing.T) {
	const rate, total, connections = 1000, 2500, 3
	var instants []int64
	all := make([]*paced, connections)
	for index := range all {
		all[index] = &paced{}
		all[index].plan(rate, total, connections, index)
		for k := range all[index].planned {
			instants = append(instants, all[index].instant(k))
		}
	}
	sort.Slice(instants, func(a, b int) bool { return instants[a] < instants[b] })
	if len(instants) != total {
		t.Fatalf("the connections plan %d messages, not %d", len(instants), total)
	}
	// Message j leaves j/rate seconds after the step's start.
	for number, instant := range instants {
		if instant != int64(number)*nanosecondsPerSecond/rate {
			t.Fatalf("message %d is planned at %d ns", number, instant)
		}
	}
	for _, now := range []int64{-1, 0, 1, 999_999, 1_000_000, 1_000_001, 2_000_000, 1_234_567_890, 2_499_000_000, 9_000_000_000} {
		for index, p := range all {
			due := 0
			for k := range p.planned {
				if p.instant(k) <= now {
					due++
				}
			}
			if got := p.dueBy(now); got != due {
				t.Fatalf("at %d ns connection %d has %d messages due, and dueBy says %d", now, index, due, got)
			}
		}
	}
	// A plan of fewer messages than connections leaves the last ones none.
	all[2].plan(rate, 2, connections, 2)
	if all[2].planned != 0 || all[2].dueBy(9_000_000_000) != 0 {
		t.Fatal("a connection past the step's messages plans one")
	}
}

func TestLimitNamesTheToolFirst(t *testing.T) {
	cases := []struct {
		late, waited float64
		want         string
	}{{0.1, 0.9, "tool"}, {0.1, 0, "tool"}, {0.0999, 0.1, "server"}, {0, 1, "server"}, {0.0999, 0.0999, "none"}, {0, 0, "none"}}
	for _, test := range cases {
		if got := limitOf(test.late, test.waited); got != test.want {
			t.Fatalf("late %v and waited %v name %q, not %q", test.late, test.waited, got, test.want)
		}
	}
}

func TestLadderRatesRise(t *testing.T) {
	run := &options{connections: 4, workers: 2, seconds: time.Second}
	if rates, err := ladderRates("", run); rates != nil || err != nil {
		t.Fatal("no -rates is a ladder")
	}
	if rates, err := ladderRates("100,250,10000000", run); err != nil || len(rates) != 3 || rates[1] != 250 {
		t.Fatalf("three rising rates read as %v, %v", rates, err)
	}
	for _, text := range []string{"200,100", "100,100", "0", "x", "100,", "10000001", strings.Repeat("1,", ladderRatesMax) + "2"} {
		if _, err := ladderRates(text, run); err == nil {
			t.Fatalf("-rates %q passed", text)
		}
	}
	for name, wrong := range map[string]*options{
		"no -seconds":                   {connections: 4, workers: 2},
		"no worker":                     {connections: 4, workers: 0, seconds: time.Second},
		"more workers than connections": {connections: 1, workers: 2, seconds: time.Second},
	} {
		if _, err := ladderRates("100", wrong); err == nil {
			t.Fatalf("a ladder with %s passed", name)
		}
	}
}

// One connection of a ladder against the test's server, with a window of `window` messages.
func pacedAgainst(t *testing.T, b behavior, window int) *paced {
	t.Helper()
	connections, err := connect(against(t, b, options{connections: 1, inFlight: window, bytes: 64}))
	if err != nil {
		t.Fatal(err)
	}
	all, err := pace(connections)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connections[0].conn.Close() })
	return all[0]
}

// Reads until `echoes` echoes are counted, each at the instant `at` of the step.
func (p *paced) await(t *testing.T, counted *tally, echoes int, at, end int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for counted.echoed < echoes {
		if err := p.receive(func() int64 { return at }, end, counted); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d echoes came", counted.echoed, echoes)
		}
	}
}

func TestSendCountsTheLateAndTheWaited(t *testing.T) {
	// The server echoes one message each time the client sends nothing for holdWait.
	p := pacedAgainst(t, behavior{window: 1000}, 4)
	const millisecond = int64(time.Millisecond)
	// One message each millisecond: message k is planned at k ms.
	p.plan(1000, 10, 1, 0)
	var counted tally
	sendAt := func(now int64) {
		t.Helper()
		if err := p.send(now, &counted); err != nil {
			t.Fatal(err)
		}
	}
	sendAt(0)
	// Messages 1 and 2 are due: the turn finds one 1.05 ms late, and one 0.05 ms, under lateFrom.
	sendAt(2*millisecond + 50_000)
	if counted.sent != 3 || counted.free != 3 || counted.late != 1 || counted.own.total != 3 {
		t.Fatalf("after three sends with space: %+v", counted)
	}
	if counted.own.max != millisecond+50_000 {
		t.Fatalf("the longest lateness is %d ns", counted.own.max)
	}
	// Message 3 is due, and the turn finds it lateFrom late, which is late. It fills the window.
	sendAt(3*millisecond + int64(lateFrom))
	if counted.sent != 4 || counted.free != 4 || counted.late != 2 || p.count != 4 {
		t.Fatalf("after the window filled: %+v, %d on their way", counted, p.count)
	}
	// Messages 4, 5 and 6 are due, 2 ms and 1 ms late and on time, and have no space. The turn
	// counts their lateness and sends none.
	sendAt(6 * millisecond)
	if counted.sent != 4 || counted.free != 4 || counted.late != 4 || counted.own.total != 7 || p.seen != 7 {
		t.Fatalf("after three messages with no space: %+v, %d found", counted, p.seen)
	}
	// A turn that finds no new message due counts nothing.
	sendAt(6*millisecond + 500_000)
	if counted.sent != 4 || counted.late != 4 || counted.own.total != 7 {
		t.Fatalf("a turn with nothing new counted: %+v", counted)
	}
	// The four echoes, read at 9 ms of the step: the messages took 9, 8, 7 and 6 ms less
	// lateFrom. The step's time ends at 8.5 ms, so no echo is inside it.
	p.await(t, &counted, 4, 9*millisecond, 8*millisecond+500_000)
	if counted.latency.total != 4 || counted.latency.max != 9*millisecond || counted.inTime != 0 || p.count != 0 {
		t.Fatalf("after four echoes: latency %d counted, the longest %d ns, %d in time, %d on their way",
			counted.latency.total, counted.latency.max, counted.inTime, p.count)
	}
	if got := counted.latency.percentile(0.5); got < 7000 || got > 7000*(1+1.0/(1<<histogramSubBits)) {
		t.Fatalf("the second latency of four reads %v µs, not 7,000", got)
	}
	// Messages 7, 8 and 9 are due at 9 ms, 2 ms and 1 ms late and on time. Messages 4 to 7
	// leave: three of them waited since an earlier turn, and message 7 had space at its first.
	sendAt(9 * millisecond)
	if counted.sent != 8 || counted.free != 5 || counted.late != 6 || counted.own.total != 10 || p.seen != 10 {
		t.Fatalf("after the sends that waited: %+v, %d found", counted, p.seen)
	}
	// Their four echoes, read inside a step that ends at 20 ms.
	p.await(t, &counted, 8, 19*millisecond, 20*millisecond)
	if counted.inTime != 4 || p.count != 0 {
		t.Fatalf("after each echo: %d in time, %d on their way", counted.inTime, p.count)
	}
	// With space again, the two messages left leave. They waited too, and then no message stays
	// due.
	sendAt(19 * millisecond)
	if counted.sent != 10 || counted.free != 5 || counted.late != 6 || counted.own.total != 10 || p.next != p.planned {
		t.Fatalf("after the last sends: %+v", counted)
	}
	// What the step's line gives: 6 of the 10 messages found late, and 5 of 10 that waited.
	line := resultOf(1000, 10*time.Millisecond, 10, &counted)
	if line.Late != 0.6 || line.Waited != 0.5 || line.Limit != "tool" || line.Sent != 10 || line.Reached != 400 {
		t.Fatalf("the step's line: %+v", line)
	}
	if sum := line.Bins.sum(); sum != 8 || line.Bins.PerDecade != binsPerDecade {
		t.Fatalf("the line's bins count %d echoes: %+v", sum, line.Bins)
	}
}

func (b binned) sum() uint64 {
	total := uint64(0)
	for _, count := range b.Counts {
		total += count
	}
	return total
}

func TestAFullWindowNamesTheServer(t *testing.T) {
	// The server echoes nothing while messages arrive. Each turn comes 10 µs after a message's
	// instant, so the tool is never late, and the window of 2 holds two of 100 messages.
	p := pacedAgainst(t, behavior{window: 1000}, 2)
	p.plan(1000, 100, 1, 0)
	var counted tally
	for k := range int64(100) {
		if err := p.send(k*int64(time.Millisecond)+10_000, &counted); err != nil {
			t.Fatal(err)
		}
	}
	if counted.sent != 2 || counted.free != 2 || counted.late != 0 || counted.own.total != 100 {
		t.Fatalf("after 100 turns against a full window: %+v", counted)
	}
	// 98 of 100 waited, and none was late: the server was the limit.
	line := resultOf(1000, 100*time.Millisecond, 100, &counted)
	if line.Late != 0 || line.Waited != 0.98 || line.Limit != "server" || line.OwnLateness != 10 {
		t.Fatalf("the step's line: %+v", line)
	}
	p.await(t, &counted, 2, 0, 0)
}

func TestAnEchoOfNoMessageFails(t *testing.T) {
	p := pacedAgainst(t, behavior{}, 4)
	p.plan(1000, 4, 1, 0)
	var counted tally
	// A frame that the connection's count does not hold: its echo answers no message.
	if _, err := syscall.Write(p.fd, p.c.batch[:p.c.frameLen]); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		err := p.receive(func() int64 { return 0 }, 0, &counted)
		if err != nil && strings.Contains(err.Error(), "an echo of no message") {
			return
		}
		if err != nil || counted.echoed != 0 {
			t.Fatalf("the echo of no message: %v, %d echoes counted", err, counted.echoed)
		}
	}
	t.Fatal("no echo came")
}

func TestResultCountsTheUnsentAsWaited(t *testing.T) {
	// 100 planned, 40 found due and sent with space, none late: the 60 that never left waited.
	counted := tally{sent: 40, free: 40, echoed: 40, inTime: 30}
	for range 40 {
		counted.own.add(0)
	}
	counted.latency.add(2_000_000)
	line := resultOf(50, 2*time.Second, 100, &counted)
	if line.Waited != 0.6 || line.Late != 0 || line.Limit != "server" || line.Reached != 15 || line.Latency.Max != 2000 {
		t.Fatalf("the step's line: %+v", line)
	}
	// The late share is of the messages that a turn found due, and not of the ones with space.
	counted.late, counted.free = 4, 10
	if line = resultOf(50, 2*time.Second, 100, &counted); line.Late != 0.1 || line.Waited != 0.9 || line.Limit != "tool" {
		t.Fatalf("the step's line with 4 of 40 late: %+v", line)
	}
	if empty := resultOf(50, time.Second, 0, &tally{}); empty.Late != 0 || empty.Waited != 0 || empty.Limit != "none" || len(empty.Bins.Counts) != 0 {
		t.Fatalf("a step of no message: %+v", empty)
	}
}

// The lines of JSON that a ladder wrote after its settings.
func ladderLines(t *testing.T, out string) []result {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.HasPrefix(lines[0], "websocket-load: ws://") {
		t.Fatalf("the first line is %q", lines[0])
	}
	steps := make([]result, len(lines)-1)
	for index, line := range lines[1:] {
		if err := json.Unmarshal([]byte(line), &steps[index]); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
	}
	return steps
}

func TestLadderCountsEachEchoOfEachStep(t *testing.T) {
	cases := map[string]struct {
		server behavior
		run    options
	}{
		"small":      {behavior{}, options{connections: 3, workers: 2, inFlight: 64, bytes: 64}},
		"one worker": {behavior{}, options{connections: 2, workers: 1, inFlight: 64, bytes: 300}},
		"fragments":  {behavior{fragments: true}, options{connections: 2, workers: 2, inFlight: 64, bytes: 70000}},
		"compressed": {behavior{deflate: true}, options{connections: 2, workers: 2, inFlight: 64, bytes: 1024, deflate: true}},
	}
	for name, test := range cases {
		run := against(t, test.server, test.run)
		run.rates, run.seconds = []int{200, 500}, 200*time.Millisecond
		if _, err := os.Stat("/proc/self/task"); err == nil {
			run.pid = os.Getpid()
		}
		var out bytes.Buffer
		if status := ladder(run, &out); status != 0 {
			t.Fatalf("%s: the ladder exited %d", name, status)
		}
		steps := ladderLines(t, out.String())
		if len(steps) != 2 {
			t.Fatalf("%s: %d steps", name, len(steps))
		}
		for index, line := range steps {
			planned := run.rates[index] / 5
			// A machine that stalls at the step's end leaves a message unsent, so the test
			// asks for most of them, and for the echo of each one sent.
			if line.Rate != run.rates[index] || line.Seconds != 0.2 || line.Planned != planned || line.Sent < planned*4/5 || line.Echoed != line.Sent {
				t.Fatalf("%s: the step at %d: %+v", name, run.rates[index], line)
			}
			if line.Reached <= 0 || line.Reached > float64(line.Rate) || line.Latency.P50 <= 0 || line.Latency.P99 < line.Latency.P50 || line.Latency.Max < line.Latency.P999 {
				t.Fatalf("%s: the step at %d reached %v with latency %+v", name, run.rates[index], line.Reached, line.Latency)
			}
			if line.Bins.sum() != uint64(line.Echoed) || line.Bins.PerDecade != binsPerDecade || line.Bins.First+len(line.Bins.Counts) > binCount {
				t.Fatalf("%s: the step at %d counts its %d echoes in %+v", name, run.rates[index], line.Echoed, line.Bins)
			}
			if (run.pid != 0) != (line.Busy != nil) {
				t.Fatalf("%s: the server's share with -pid %d is %v", name, run.pid, line.Busy)
			}
		}
	}
}

// How long TestCPUTimeOfAProcess waits for 10 ms of a child's work, on a machine that gives the
// child little of a core.
const cpuTimeWait = 10 * time.Second

func TestCPUTimeOfAProcess(t *testing.T) {
	if _, err := os.Stat("/proc/self/task"); err != nil {
		t.Skip("no /proc on this system")
	}
	// A child that works on one thread. This process's own threads end as its tests do, and a
	// thread that ended takes its time out of the sum.
	child := exec.Command("sh", "-c", "while :; do :; done")
	started := time.Now()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	before, err := cpuNanoseconds(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	// The child's work counts in its time, which one thread holds under the time that passed.
	for added := int64(0); added < int64(10*time.Millisecond); {
		if time.Since(started) > cpuTimeWait {
			t.Fatalf("%v of the child's work added %d ns", cpuTimeWait, added)
		}
		time.Sleep(time.Millisecond)
		after, err := cpuNanoseconds(child.Process.Pid)
		if err != nil || after > int64(time.Since(started)) {
			t.Fatalf("the child ran %d ns in %v, %v", after, time.Since(started), err)
		}
		added = after - before
	}
	// No process has the number 0 of -pid's default, or one past the kernel's highest.
	if _, err = cpuNanoseconds(1 << 30); err == nil {
		t.Fatal("a process that does not exist has a CPU time")
	}
}

func TestStepNamesTheServerWhereTheWindowFills(t *testing.T) {
	// The server echoes nothing while messages arrive, so the window of 4 fills at once.
	run := against(t, behavior{window: 1000}, options{connections: 1, workers: 1, inFlight: 4, bytes: 64})
	run.seconds = 100 * time.Millisecond
	connections, err := connect(run)
	if err != nil {
		t.Fatal(err)
	}
	all, err := pace(connections)
	if err != nil {
		t.Fatal(err)
	}
	line, err := step(run, all, 2000)
	if err != nil {
		t.Fatal(err)
	}
	// A machine that gives the load too little of a core makes its turns late. The load then
	// names itself first, as TestLimitNamesTheToolFirst holds, and TestAFullWindowNamesTheServer
	// holds the server's name on a clock of its own.
	limit := "server"
	if line.Late >= lateShareMax {
		limit = "tool"
	}
	if line.Planned != 200 || line.Sent >= line.Planned || line.Sent < 4 || line.Echoed != line.Sent || line.Limit != limit || line.Waited < 0.9 {
		t.Fatalf("the step against a server that waits: %+v", line)
	}
	// An echo comes 10 ms after the last send, so the step reaches a small part of its rate.
	if line.Reached >= 200 || line.Latency.P50 < 1000 {
		t.Fatalf("the step reached %v with a p50 of %v µs", line.Reached, line.Latency.P50)
	}
	connections[0].close()
}

func TestLadderFailsWhereAnEchoIsMissingOrWrong(t *testing.T) {
	ladderDrainWait = 30 * time.Millisecond
	defer func() { ladderDrainWait = 5 * time.Second }()
	cases := map[string]behavior{
		// One echo each 10 ms: 16 messages on their way take longer than the wait after the step.
		"no echo in time": {window: 1000},
		"a changed byte":  {corrupt: true},
		"an early close":  {stopAfter: 3},
	}
	for name, server := range cases {
		run := against(t, server, options{connections: 1, workers: 1, inFlight: 16, bytes: 64})
		run.rates, run.seconds = []int{1000}, 50*time.Millisecond
		var out bytes.Buffer
		if status := ladder(run, &out); status != 1 {
			t.Fatalf("%s: the ladder exited %d", name, status)
		}
		if steps := ladderLines(t, out.String()); len(steps) != 0 {
			t.Fatalf("%s: the failed step wrote a line: %+v", name, steps)
		}
	}
}
