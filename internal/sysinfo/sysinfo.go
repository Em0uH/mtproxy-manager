package sysinfo

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var startTime = time.Now()

// Info holds lightweight host telemetry for the web dashboard.
type Info struct {
	OS            string  `json:"os"`
	Arch          string  `json:"arch"`
	NumCPU        int     `json:"num_cpu"`
	GoVersion     string  `json:"go_version"`
	UptimeSeconds int64   `json:"uptime_seconds"`
	Goroutines    int     `json:"goroutines"`
	AppMemMB      float64 `json:"app_mem_mb"`
	SysMemTotalMB uint64  `json:"sys_mem_total_mb"`
	SysMemUsedMB  uint64  `json:"sys_mem_used_mb"`
	LoadAvg1      string  `json:"load_avg_1"`
}

func Collect() Info {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	info := Info{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		NumCPU:        runtime.NumCPU(),
		GoVersion:     runtime.Version(),
		UptimeSeconds: int64(time.Since(startTime).Seconds()),
		Goroutines:    runtime.NumGoroutine(),
		AppMemMB:      float64(ms.Alloc) / (1024 * 1024),
	}
	if total, used, ok := readProcMeminfo(); ok {
		info.SysMemTotalMB = total
		info.SysMemUsedMB = used
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			info.LoadAvg1 = fields[0]
		}
	}
	return info
}

func readProcMeminfo() (totalMB, usedMB uint64, ok bool) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 {
		return 0, 0, false
	}
	usedKB := totalKB
	if availKB <= totalKB {
		usedKB = totalKB - availKB
	}
	return totalKB / 1024, usedKB / 1024, true
}
