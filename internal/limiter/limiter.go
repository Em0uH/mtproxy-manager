package limiter

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Bucket is a lightweight token-bucket rate limiter operating in bytes per second.
// rate == 0 disables limiting.
type Bucket struct {
	mu       sync.Mutex
	rateBps  float64
	burst    float64
	tokens   float64
	lastTime time.Time
}

// NewBucket creates a token bucket limiter from KB/s (1 KB/s = 1024 B/s).
func NewBucket(limitKBps int64) *Bucket {
	b := &Bucket{lastTime: time.Now()}
	b.SetLimitKBps(limitKBps)
	return b
}

// SetLimitKBps dynamically updates the rate limit without restarting connections.
func (b *Bucket) SetLimitKBps(limitKBps int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limitKBps <= 0 {
		b.rateBps = 0
		b.burst = 0
		b.tokens = 0
		return
	}
	b.rateBps = float64(limitKBps) * 1024.0
	// Allow a short burst (~0.5s or minimum 32 KiB) so small TLS/MTProto frames stay snappy.
	burst := b.rateBps * 0.5
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	b.burst = burst
	if b.tokens > b.burst || b.tokens == 0 {
		b.tokens = b.burst
	}
	b.lastTime = time.Now()
}

// Wait blocks until n bytes are permitted or ctx is cancelled.
func (b *Bucket) Wait(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	remaining := float64(n)
	for remaining > 0 {
		b.mu.Lock()
		if b.rateBps <= 0 {
			b.mu.Unlock()
			return nil
		}
		now := time.Now()
		elapsed := now.Sub(b.lastTime).Seconds()
		b.lastTime = now
		if elapsed > 0 {
			b.tokens += elapsed * b.rateBps
			if b.tokens > b.burst {
				b.tokens = b.burst
			}
		}

		take := remaining
		if take > b.burst {
			take = b.burst
		}
		if b.tokens >= take {
			b.tokens -= take
			remaining -= take
			b.mu.Unlock()
			continue
		}

		need := take - b.tokens
		waitSec := need / b.rateBps
		b.tokens -= take
		remaining -= take
		b.mu.Unlock()

		waitDur := time.Duration(waitSec * float64(time.Second))
		if waitDur <= 0 {
			continue
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

// Meter tracks per-proxy cumulative bytes, active connections, quota, and speed limits.
type Meter struct {
	uploadBytes   atomic.Int64
	downloadBytes atomic.Int64
	activeConns   atomic.Int64
	totalConns    atomic.Int64
	quotaBytes    atomic.Int64
	maxConns      atomic.Int64
	upLimiter     *Bucket
	downLimiter   *Bucket

	// Speed sampling
	sampleMu       sync.Mutex
	lastSampleAt   time.Time
	lastSampleUp   int64
	lastSampleDown int64
	upBps          float64
	downBps        float64
}

func NewMeter(uploadBytes, downloadBytes, quotaBytes, upKBps, downKBps int64, maxConns int) *Meter {
	m := &Meter{
		upLimiter:    NewBucket(upKBps),
		downLimiter:  NewBucket(downKBps),
		lastSampleAt: time.Now(),
		lastSampleUp: uploadBytes,
		lastSampleDown: downloadBytes,
	}
	m.uploadBytes.Store(uploadBytes)
	m.downloadBytes.Store(downloadBytes)
	m.quotaBytes.Store(quotaBytes)
	m.maxConns.Store(int64(maxConns))
	return m
}

func (m *Meter) UpdateLimits(quotaBytes, upKBps, downKBps int64, maxConns int) {
	m.quotaBytes.Store(quotaBytes)
	m.maxConns.Store(int64(maxConns))
	m.upLimiter.SetLimitKBps(upKBps)
	m.downLimiter.SetLimitKBps(downKBps)
}

func (m *Meter) ResetTraffic() {
	m.uploadBytes.Store(0)
	m.downloadBytes.Store(0)
	m.sampleMu.Lock()
	m.lastSampleAt = time.Now()
	m.lastSampleUp = 0
	m.lastSampleDown = 0
	m.upBps = 0
	m.downBps = 0
	m.sampleMu.Unlock()
}

func (m *Meter) UploadBytes() int64   { return m.uploadBytes.Load() }
func (m *Meter) DownloadBytes() int64 { return m.downloadBytes.Load() }
func (m *Meter) TotalBytes() int64    { return m.uploadBytes.Load() + m.downloadBytes.Load() }
func (m *Meter) ActiveConns() int64   { return m.activeConns.Load() }
func (m *Meter) TotalConns() int64    { return m.totalConns.Load() }

func (m *Meter) AddUpload(n int64)   { m.uploadBytes.Add(n) }
func (m *Meter) AddDownload(n int64) { m.downloadBytes.Add(n) }

func (m *Meter) QuotaExceeded() bool {
	q := m.quotaBytes.Load()
	return q > 0 && m.TotalBytes() >= q
}

func (m *Meter) WaitUpload(ctx context.Context, n int) error {
	return m.upLimiter.Wait(ctx, n)
}

func (m *Meter) WaitDownload(ctx context.Context, n int) error {
	return m.downLimiter.Wait(ctx, n)
}

// AcquireConn checks max connection limit and increments active counter.
func (m *Meter) AcquireConn() bool {
	limit := m.maxConns.Load()
	for {
		cur := m.activeConns.Load()
		if limit > 0 && cur >= limit {
			return false
		}
		if m.activeConns.CompareAndSwap(cur, cur+1) {
			m.totalConns.Add(1)
			return true
		}
	}
}

func (m *Meter) ReleaseConn() {
	if m.activeConns.Add(-1) < 0 {
		m.activeConns.Store(0)
	}
}

// Sample updates and returns smoothed upload/download bytes per second.
func (m *Meter) Sample() (upBps, downBps float64) {
	m.sampleMu.Lock()
	defer m.sampleMu.Unlock()
	now := time.Now()
	dt := now.Sub(m.lastSampleAt).Seconds()
	curUp := m.uploadBytes.Load()
	curDown := m.downloadBytes.Load()
	if dt >= 0.25 {
		du := curUp - m.lastSampleUp
		dd := curDown - m.lastSampleDown
		if du < 0 {
			du = 0
		}
		if dd < 0 {
			dd = 0
		}
		m.upBps = float64(du) / dt
		m.downBps = float64(dd) / dt
		m.lastSampleAt = now
		m.lastSampleUp = curUp
		m.lastSampleDown = curDown
	}
	return m.upBps, m.downBps
}
