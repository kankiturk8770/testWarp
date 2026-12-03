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

var perfOnce struct {
	sync.Once
	p    Perf
	over string
}

// SetPerf forces a profile (low, normal, high); empty is automatic.
func SetPerf(name string) {
	perfOnce.over = name
}

func perfProfile() Perf {
	perfOnce.Do(func() {
		name := perfOnce.over
		if name == "" || name == "auto" {
			mb := memTotalMB()
			switch {
			case mb > 0 && mb < 3000 || runtime.NumCPU() <= 4:
				name = "low"
			case mb >= 7000 && runtime.NumCPU() >= 8:
				name = "high"
			default:
				name = "normal"
			}
		}
		switch name {
		case "low":
			perfOnce.p = Perf{Name: "low", TCPDefault: 256 << 10, TCPMax: 2 << 20, Queue: 256, UDPBuffer: 1 << 20}
		case "high":
			perfOnce.p = Perf{Name: "high", TCPDefault: 2 << 20, TCPMax: 16 << 20, Queue: 1024, UDPBuffer: 8 << 20}
		default:
			perfOnce.p = Perf{Name: "normal", TCPDefault: 1 << 20, TCPMax: 8 << 20, Queue: 512, UDPBuffer: 4 << 20}
		}
		logf("perf: %s profile (%d MB RAM, %d CPUs)", perfOnce.p.Name, memTotalMB(), runtime.NumCPU())
	})
	return perfOnce.p
}

func udpBuffer() int { return perfProfile().UDPBuffer }

func memTotalMB() int {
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
}
