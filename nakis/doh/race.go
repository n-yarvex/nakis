package doh

import (
	"context"
	"errors"
	"time"
)

var errNone = errors.New("doh: nothing to try")

func first[T any](ctx context.Context, n int, stagger time.Duration, try func(context.Context, int) (T, error), drop func(T)) (T, error) {
	var zero T
	if n == 0 {
		return zero, errNone
	}
	type result struct {
		i   int
		v   T
		err error
	}
	res := make(chan result, n)
	cancels := make([]context.CancelFunc, 0, n)
	defer func() {
		for _, c := range cancels {
			c()
		}
	}()
	start := func() {
		i := len(cancels)
		c, cancel := context.WithCancel(ctx)
		cancels = append(cancels, cancel)
		go func() {
			v, err := try(c, i)
			res <- result{i, v, err}
		}()
	}
	timer := time.NewTimer(stagger)
	defer timer.Stop()
	start()
	var err error
	for done := 0; done < n; {
		select {
		case r := <-res:
			done++
			if r.err == nil {
				cancels[r.i] = func() {}
				if drop != nil {
					go func(late int) {
						for range late {
							if r := <-res; r.err == nil {
								drop(r.v)
							}
						}
					}(len(cancels) - done)
				}
				return r.v, nil
			}
			err = r.err
			if len(cancels) < n && done == len(cancels) {
				start()
				timer.Reset(stagger)
			}
		case <-timer.C:
			if len(cancels) < n {
				start()
				timer.Reset(stagger)
			}
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	return zero, err
}
