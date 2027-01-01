package httpx

import (
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
)

// RateLimit allows max requests per window per client, then answers 429. Counts
// are in memory only; a restart clears them.
func RateLimit(max int, window time.Duration, now func() time.Time) fiber.Handler {
	l := &windowLimiter{max: max, window: window, hits: map[string]*hitWindow{}}
	return func(c *fiber.Ctx) error {
		if !l.allow(ClientKey(c), now()) {
			return fiber.NewError(fiber.StatusTooManyRequests, "Too many tries. Wait a few minutes and try again.")
		}
		return c.Next()
	}
}

type hitWindow struct {
	start time.Time
	count int
}

type windowLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*hitWindow
	swept  time.Time
}

func (l *windowLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Drop expired windows so the map can't grow without bound. At most once a
	// minute, so a crowd of addresses can't make every request scan it.
	if len(l.hits) > 10000 && now.Sub(l.swept) >= time.Minute {
		l.swept = now
		for k, h := range l.hits {
			if now.Sub(h.start) >= l.window {
				delete(l.hits, k)
			}
		}
	}

	h := l.hits[key]
	if h == nil || now.Sub(h.start) >= l.window {
		l.hits[key] = &hitWindow{start: now, count: 1}
		return true
	}
	h.count++
	return h.count <= l.max
}

// refund takes back one hit counted by allow.
func (l *windowLimiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.hits[key]; h != nil && h.count > 0 {
		h.count--
	}
}

// Limiter allows max uses of one key per window, for a limit on something other
// than the client, such as the address a mail goes to. Counts are in memory.
type Limiter struct {
	l   windowLimiter
	now func() time.Time
}

func NewLimiter(max int, window time.Duration, now func() time.Time) *Limiter {
	return &Limiter{l: windowLimiter{max: max, window: window, hits: map[string]*hitWindow{}}, now: now}
}

// Allow counts one use and reports whether it was within the limit.
func (l *Limiter) Allow(key string) bool { return l.l.allow(key, l.now()) }

// Budget caps failed attempts two ways. Per (client, account): a person who
// keeps failing is stopped, but only for their own address, so someone who knows
// an account's email cannot lock the real owner out from elsewhere. Per account
// across all addresses, a higher cap that stops guessing spread over many
// addresses. There is no cap across all accounts: it would let one attacker
// block every login.
type Budget struct {
	perPair, perKey windowLimiter
	now             func() time.Time
}

func NewBudget(perPair, perKey int, window time.Duration, now func() time.Time) *Budget {
	return &Budget{
		perPair: windowLimiter{max: perPair, window: window, hits: map[string]*hitWindow{}},
		perKey:  windowLimiter{max: perKey, window: window, hits: map[string]*hitWindow{}},
		now:     now,
	}
}

// Take counts an attempt before it is made, so a burst can't slip past the cap.
// It reports false when this client or the account has none left. A client that
// is already refused doesn't use up the account's allowance.
func (b *Budget) Take(client, key string) bool {
	now := b.now()
	return b.perPair.allow(client+"|"+key, now) && b.perKey.allow(key, now)
}

// Refund returns an attempt that turned out to be good.
func (b *Budget) Refund(client, key string) {
	b.perPair.refund(client + "|" + key)
	b.perKey.refund(key)
}

// FailureLimiter blocks a client after max failures in a window. Successes are
// not counted.
type FailureLimiter struct {
	l   windowLimiter
	now func() time.Time
}

func NewFailureLimiter(max int, window time.Duration, now func() time.Time) *FailureLimiter {
	return &FailureLimiter{l: windowLimiter{max: max, window: window, hits: map[string]*hitWindow{}}, now: now}
}

// Blocked reports whether the client has used up its failures.
func (f *FailureLimiter) Blocked(c *fiber.Ctx) bool {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	h := f.l.hits[ClientKey(c)]
	return h != nil && f.now().Sub(h.start) < f.l.window && h.count >= f.l.max
}

// Fail counts one failure.
func (f *FailureLimiter) Fail(c *fiber.Ctx) { f.l.allow(ClientKey(c), f.now()) }
