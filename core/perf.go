package core

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Perf sizes buffers to the phone: a small phone gets small queues and windows (less memory,
// less bufferbloat), a large one room for bursts. Picked once from the RAM and CPUs.
type Perf struct {
	Name string
	// TCP buffers of our stack (default, max) and the packet queues
	TCPDefault, TCPMax int
	Queue              int
	UDPBuffer          int
}

// perf is the profile in use: picked on first use, again after SetPerf changes it.
var perf struct {
	sync.Mutex
	over string
	p    *Perf
}

// SetPerf forces a profile (low, normal, high); empty or "auto" picks it from the phone.
func SetPerf(name string) {
	perf.Lock()
	if name != perf.over {
		perf.over = name
		perf.p = nil
	}
	perf.Unlock()
}

func perfProfile() Perf {
	perf.Lock()
	defer perf.Unlock()
	if perf.p == nil {
		mb := memTotalMB()
		p := perfFor(perf.over, mb, runtime.NumCPU())
		perf.p = &p
		logf("perf: %s profile (%d MB RAM, %d CPUs)", p.Name, mb, runtime.NumCPU())
	}
	return *perf.p
}

// perfFor picks the profile for a phone with mb of RAM and cpus cores (pure, tested). A phone
// with plenty of RAM is never "low" for having only four cores.
func perfFor(over string, mb, cpus int) Perf {
	name := over
	if name == "" || name == "auto" {
		switch {
		case mb > 0 && mb < 3000:
			name = "low"
		case mb >= 7000 && cpus >= 4:
			name = "high"
		default:
			name = "normal"
		}
	}
	switch name {
	case "low":
		return Perf{Name: "low", TCPDefault: 256 << 10, TCPMax: 2 << 20, Queue: 256, UDPBuffer: 1 << 20}
	case "high":
		return Perf{Name: "high", TCPDefault: 2 << 20, TCPMax: 16 << 20, Queue: 1024, UDPBuffer: 8 << 20}
	}
	return Perf{Name: "normal", TCPDefault: 1 << 20, TCPMax: 8 << 20, Queue: 512, UDPBuffer: 4 << 20}
}

// memTotalMB is read once: the phone's RAM does not change.
var memTotalMB = sync.OnceValue(func() int {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			f := strings.Fields(v)
			if len(f) > 0 {
				kb, _ := strconv.Atoi(f[0])
				return kb / 1024
			}
		}
	}
	return 0
})

func udpBuffer() int { return perfProfile().UDPBuffer }
