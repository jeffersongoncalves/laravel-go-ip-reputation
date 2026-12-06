package ipreputation

import (
	"context"
	"fmt"
	"time"

	"go.laravel.com/cache"
)

func store(ctx context.Context, name string) *cache.Cache {
	if name != "" {
		return cache.Use(name)
	}
	return cache.From(ctx)
}

// ResetsIn is the time until window resets (at least 1s).
func ResetsIn(window Window) time.Duration {
	now := time.Now().UTC()
	var end time.Time
	switch window {
	case PerMinute:
		end = now.Truncate(time.Minute).Add(time.Minute)
	case PerDay:
		end = now.Truncate(24 * time.Hour).Add(24 * time.Hour)
	default:
		end = time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	}
	return max(end.Sub(now).Truncate(time.Second), time.Second)
}

func bucket(window Window) string {
	now := time.Now().UTC()
	switch window {
	case PerMinute:
		return fmt.Sprint(now.Unix() / 60)
	case PerDay:
		return fmt.Sprint(now.Unix() / 86_400)
	default:
		return now.Format("2006-01")
	}
}

// Quota counts requests per minute, UTC day and UTC month in the cache.
//
// ponytail: counters live in the cache, so a cache flush forgets what was spent. Move them to a
// table if that ever matters more than one extra day.
type Quota struct {
	store  string
	name   string
	limits Limits
}

// NewQuota returns the counters name in cache store storeName ("" = default store).
func NewQuota(storeName, name string, limits Limits) *Quota {
	return &Quota{store: storeName, name: name, limits: limits}
}

func (q *Quota) key(window Window) string {
	return fmt.Sprintf("ip-reputation:quota:%s:%s:%s", q.name, window, bucket(window))
}

// Consume takes one request out of every limited window, or none at all. A full window is a
// [*QuotaExceededError].
func (q *Quota) Consume(ctx context.Context) error {
	c := store(ctx, q.store)
	var taken []string
	for _, window := range Windows {
		limit := q.limits.Get(window)
		if limit == 0 {
			continue
		}
		key := q.key(window)
		used, err := c.IncrementOrAdd(ctx, key, 1, ResetsIn(window)+time.Minute)
		if err != nil {
			return err
		}
		taken = append(taken, key)
		if used > limit {
			for _, undo := range taken {
				if _, _, err := c.Increment(ctx, undo, -1); err != nil {
					return err
				}
			}
			return &QuotaExceededError{Provider: q.name, Window: string(window), RetryAfter: ResetsIn(window)}
		}
	}
	return nil
}

// Exhaust records that the provider said window is full (HTTP 429): no calls until it resets.
func (q *Quota) Exhaust(ctx context.Context, window Window) error {
	limit := q.limits.Get(window)
	if limit == 0 {
		return nil
	}
	return store(ctx, q.store).Put(ctx, q.key(window), limit, ResetsIn(window)+time.Minute)
}

// Remaining is the requests left per limited window (unlimited windows are absent).
func (q *Quota) Remaining(ctx context.Context) (map[Window]int64, error) {
	c := store(ctx, q.store)
	left := map[Window]int64{}
	for _, window := range Windows {
		limit := q.limits.Get(window)
		if limit == 0 {
			continue
		}
		used, _, err := c.Get[int64](ctx, q.key(window))
		if err != nil {
			return nil, err
		}
		left[window] = max(limit-used, 0)
	}
	return left, nil
}

// Available reports whether one more request fits in every window.
func (q *Quota) Available(ctx context.Context) (bool, error) {
	left, err := q.Remaining(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range left {
		if n == 0 {
			return false, nil
		}
	}
	return true, nil
}
