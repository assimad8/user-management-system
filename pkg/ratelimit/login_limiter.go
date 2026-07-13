package ratelimit

import "time"

func NewLoginLimiter(maxAttemps int, per time.Duration) *Limiter {
	refillRate := float64(maxAttemps) / per.Seconds()
	return New(float64(maxAttemps), refillRate)
}
