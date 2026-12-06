package core

import (
	"context"
	"sync"
	"time"
)

// The scanner's pacing (0.18.5 in the app, here since 0.20.0): probes leave evenly, never in a
// burst. A phone's Wi-Fi or SIM buffer that gets 64–128 packets at once drops its own packets,
// and Cloudflare's flood guard drops a key's handshakes that come too close: both made healthy
// gateways look dead.
const (
	scanRateStart  = 28.0
	scanRateMin    = 8.0
	scanRateMax    = 40.0
	scanRateCruise = 14.0
)

// adapt says when to slow down and speed up: the outcomes are judged in windows of window
// probes. A window whose timeout share jumps spike or more above the scan's usual share (and is
// at least floor) means a buffer or a flood guard is dropping: the rate is cut to cut of itself.
// A window with heavy or more timeouts never speeds up; one with drown or more cuts the rate
// while it is above cruise. Only a window no worse than usual + calm and below heavy raises it
// by step. The usual share follows each window slowly (weight).
type adapt struct {
	rate, min, max                                              float64
	window                                                      int
	spike, floor, calm, cut, step, weight, heavy, drown, cruise float64

	usual     float64 // -1 before the first window
	slowdowns int
	seen      int
	lost      int
}

func newAdapt(start float64) *adapt {
	a := &adapt{min: scanRateMin, max: scanRateMax, window: 40, spike: 0.25, floor: 0.4, calm: 0.05, cut: 0.6,
		step: 2, weight: 0.2, heavy: 0.6, drown: 0.9, cruise: scanRateCruise, usual: -1}
	a.rate = min(max(start, a.min), a.max)
	return a
}

// report takes one probe's outcome; it returns the new rate when this one closed a window that
// changed it.
func (a *adapt) report(answered bool) (float64, bool) {
	a.seen++
	if !answered {
		a.lost++
	}
	if a.seen < a.window {
		return 0, false
	}
	share := float64(a.lost) / float64(a.seen)
	a.seen, a.lost = 0, 0
	before := a.rate
	spiked := a.usual >= 0 && share-a.usual >= a.spike && share >= a.floor
	switch {
	case spiked:
		a.rate = max(a.min, a.rate*a.cut)
		a.slowdowns++
	case share >= a.drown && a.rate > a.cruise:
		a.rate = max(a.cruise, a.rate*a.cut)
		a.slowdowns++
	case a.usual >= 0 && share < a.heavy && share <= a.usual+a.calm:
		a.rate = min(a.max, a.rate+a.step)
	}
	if a.usual < 0 {
		a.usual = share
	} else {
		a.usual += (share - a.usual) * a.weight
	}
	return a.rate, a.rate != before
}

// pacer lets probes leave at most rate a second, evenly: the slot is taken under the lock, the
// wait happens outside it, so the workers stay parallel. With an adapt, report moves the rate.
type pacer struct {
	mu    sync.Mutex
	rate  float64
	next  time.Time
	adapt *adapt
	judge sync.Mutex
	// onChange hears every change of the rate (with the usual timeout share so far)
	onChange func(rate, usual float64)
}

// newPacer paces at rate a second (adaptive: moving between scanRateMin and scanRateMax).
func newPacer(rate float64, adaptive bool) *pacer {
	if rate <= 0 {
		rate = scanRateStart
	}
	p := &pacer{rate: rate}
	if adaptive {
		p.adapt = newAdapt(rate)
		p.rate = p.adapt.rate
	}
	return p
}

func (p *pacer) interval() time.Duration {
	return time.Duration(float64(time.Second) / p.rate)
}

// wait takes the next slot and waits for it; false when ctx ended first.
func (p *pacer) wait(ctx context.Context) bool {
	p.mu.Lock()
	now := time.Now()
	at := p.next
	if at.Before(now) {
		at = now
	}
	p.next = at.Add(p.interval())
	p.mu.Unlock()
	if d := time.Until(at); d > 0 {
		return waitCtx(ctx, d)
	}
	return ctx.Err() == nil
}

// report tells an adaptive pacer one probe's outcome.
func (p *pacer) report(answered bool) {
	if p.adapt == nil {
		return
	}
	p.judge.Lock()
	rate, changed := p.adapt.report(answered)
	usual := p.adapt.usual
	p.judge.Unlock()
	if !changed {
		return
	}
	p.mu.Lock()
	p.rate = rate
	p.mu.Unlock()
	if p.onChange != nil {
		p.onChange(rate, usual)
	}
}

// Rate is the pace right now.
func (p *pacer) Rate() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rate
}

func (p *pacer) slowdowns() int {
	if p.adapt == nil {
		return 0
	}
	p.judge.Lock()
	defer p.judge.Unlock()
	return p.adapt.slowdowns
}
