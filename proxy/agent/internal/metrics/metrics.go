// Package metrics reports what a proxy is actually costing.
//
// Read from /proc rather than by shelling out: the agent runs in a minimal
// image where top, free and df may not exist, and a metric that depends on
// a tool being installed is a metric that silently disappears.
package metrics

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Snapshot struct {
	Load1      float64
	Load5      float64
	CPUPercent float64
	MemUsedMB  int64
	MemTotalMB int64
	DiskUsedMB int64
	DiskFreeMB int64
	Uptime     int64
	At         string
}

// prev holds the last CPU reading. Utilisation is a rate, so it cannot come
// from a single sample; the first call reports zero rather than a
// fabricated number.
var prev struct {
	idle, total uint64
	have        bool
}

func Read(root string) Snapshot {
	s := Snapshot{At: time.Now().UTC().Format(time.RFC3339)}

	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(b))
		if len(f) >= 2 {
			s.Load1, _ = strconv.ParseFloat(f[0], 64)
			s.Load5, _ = strconv.ParseFloat(f[1], 64)
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) >= 1 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				s.Uptime = int64(v)
			}
		}
	}

	// MemAvailable, not MemFree. MemFree excludes cache that would be
	// reclaimed under pressure, so it reports a comfortable machine as
	// nearly full.
	if f, err := os.Open("/proc/meminfo"); err == nil {
		var total, avail int64
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			v, _ := strconv.ParseInt(fields[1], 10, 64)
			switch fields[0] {
			case "MemTotal:":
				total = v
			case "MemAvailable:":
				avail = v
			}
		}
		f.Close()
		if total > 0 {
			s.MemTotalMB = total / 1024
			s.MemUsedMB = (total - avail) / 1024
		}
	}

	if idle, total, ok := cpuTimes(); ok {
		if prev.have && total > prev.total {
			dIdle := float64(idle - prev.idle)
			dTotal := float64(total - prev.total)
			s.CPUPercent = (1 - dIdle/dTotal) * 100
			if s.CPUPercent < 0 {
				s.CPUPercent = 0
			}
		}
		prev.idle, prev.total, prev.have = idle, total, true
	}

	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err == nil {
		bs := int64(st.Bsize)
		s.DiskFreeMB = int64(st.Bavail) * bs / (1 << 20)
		s.DiskUsedMB = (int64(st.Blocks) - int64(st.Bfree)) * bs / (1 << 20)
	}
	return s
}

func cpuTimes() (idle, total uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		for i, v := range fields[1:] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				continue
			}
			total += n
			if i == 3 {
				idle = n
			}
		}
		return idle, total, true
	}
	return 0, 0, false
}
