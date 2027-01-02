package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

type counters struct {
	at                  time.Time
	total, idle, rx, tx uint64
	ram                 int
	network             bool
}

func readCounters(dir string) counters {
	c := counters{at: time.Now(), ram: -1}
	number := func(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }
	data, _ := os.ReadFile(dir + "/stat")
	line, _, _ := strings.Cut(string(data), "\n")
	f := strings.Fields(line)
	if len(f) >= 6 && f[0] == "cpu" {
		for _, v := range f[1:min(9, len(f))] {
			c.total += number(v)
		}
		c.idle = number(f[4]) + number(f[5])
	}
	data, _ = os.ReadFile(dir + "/meminfo")
	var total, avail uint64
	var found bool
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = number(f[1])
		case "MemAvailable:":
			avail = number(f[1])
			found = true
		}
	}
	if found && total > 0 && avail <= total {
		c.ram = int(100 * (total - avail) / total)
	}
	data, _ = os.ReadFile(dir + "/net/dev")
	for _, line := range strings.Split(string(data), "\n") {
		name, stats, ok := strings.Cut(line, ":")
		f := strings.Fields(stats)
		if !ok || strings.TrimSpace(name) == "lo" || len(f) < 9 {
			continue
		}
		c.rx += number(f[0])
		c.tx += number(f[8])
		c.network = true
	}
	return c
}

type monitor struct {
	prev     counters
	cpu      int
	up, down []float64
}

func (m *monitor) sample(c counters) {
	p := m.prev
	m.prev = c
	m.cpu = -1
	if p.total > 0 && c.total > p.total && c.idle >= p.idle {
		dt := c.total - p.total
		m.cpu = int(100 * (dt - min(dt, c.idle-p.idle)) / dt)
	}
	seconds := c.at.Sub(p.at).Seconds()
	if !p.network || !c.network || seconds <= 0 || c.tx < p.tx || c.rx < p.rx {
		m.up = nil
		m.down = nil
		return
	}
	push := func(series []float64, n uint64) []float64 {
		return append(series[max(0, len(series)-119):], float64(n)/seconds)
	}
	m.up = push(m.up, c.tx-p.tx)
	m.down = push(m.down, c.rx-p.rx)
}
