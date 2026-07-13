package config

import (
	"os"
	"strconv"
	"time"
)

type Config struct {
	Environment string

	ServerPort string

	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string
	DBSSLMode  string

	RedisAddr     string
	RedisPassword string

	JWTSecret   string
	JWTIssuer   string
	JWTLifetime time.Duration

	RefreshLifetime           time.Duration
	LoginChallengeLifetime    time.Duration
	EmailVerificationLifetime time.Duration
	PasswordResetLifetime     time.Duration
	EmailChangeLifetime       time.Duration

	BcryptCost int
	SetupToken string

	AllowedOrigins []string

	TwoFactorIssuerName string
}

// Load reads from environment variables, falling back to sane defaults
// when a variable isn't set. The fallback for host-dependent values
// (DB_HOST, REDIS_ADDR) is chosen based on APP_ENV:
//   - "docker" (the default) -> service names, correct when running
//     inside docker-compose, where "postgres" and "redis" resolve via
//     Docker's internal DNS
//   - "local" -> localhost, correct when running directly via `go run`
//     against services started separately on your own machine
//
// This means a single .env file (or none at all) works correctly in
// both contexts — just set APP_ENV=local when running outside Docker,
// or leave it unset/"docker" when running via docker-compose.
func Load() *Config {
	env := getEnv("APP_ENV", "docker")

	defaultDBHost := "postgres"
	defaultRedisAddr := "redis:6379"
	if env == "local" {
		defaultDBHost = "localhost"
		defaultRedisAddr = "localhost:6379"
	}

	return &Config{
		Environment: env,

		ServerPort: getEnv("SERVER_PORT", "8080"),

		DBHost:     getEnv("DB_HOST", defaultDBHost),
		DBPort:     getEnv("DB_PORT", "5432"),
		DBUser:     getEnv("DB_USER", "postgres"),
		DBPassword: getEnv("DB_PASSWORD", "postgres"),
		DBName:     getEnv("DB_NAME", "userdb"),
		DBSSLMode:  getEnv("DB_SSLMODE", "disable"),

		RedisAddr:     getEnv("REDIS_ADDR", defaultRedisAddr),
		RedisPassword: getEnv("REDIS_PASSWORD", ""),

		JWTSecret:   getEnv("JWT_SECRET", "dev-secret-change-me"),
		JWTIssuer:   getEnv("JWT_ISSUER", "user-management"),
		JWTLifetime: getEnvDuration("JWT_LIFETIME", 15*time.Minute),

		RefreshLifetime:           getEnvDuration("REFRESH_TOKEN_LIFETIME", 7*24*time.Hour),
		LoginChallengeLifetime:    getEnvDuration("LOGIN_CHALLENGE_LIFETIME", 5*time.Minute),
		EmailVerificationLifetime: getEnvDuration("EMAIL_VERIFICATION_LIFETIME", 24*time.Hour),
		PasswordResetLifetime:     getEnvDuration("PASSWORD_RESET_LIFETIME", 30*time.Minute),
		EmailChangeLifetime:       getEnvDuration("EMAIL_CHANGE_LIFETIME", 30*time.Minute),

		BcryptCost: getEnvInt("BCRYPT_COST", 10),
		SetupToken: getEnv("SETUP_TOKEN", ""),

		AllowedOrigins: splitAndTrim(getEnv("ALLOWED_ORIGINS", "http://localhost:3000")),

		TwoFactorIssuerName: getEnv("TWO_FACTOR_ISSUER", "UserManagementApp"),
	}
}

func (c *Config) DSN() string {
	return "host=" + c.DBHost +
		" port=" + c.DBPort +
		" user=" + c.DBUser +
		" password=" + c.DBPassword +
		" dbname=" + c.DBName +
		" sslmode=" + c.DBSSLMode
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}

func splitAndTrim(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			part := s[start:i]
			// trim spaces
			for len(part) > 0 && part[0] == ' ' {
				part = part[1:]
			}
			for len(part) > 0 && part[len(part)-1] == ' ' {
				part = part[:len(part)-1]
			}
			if part != "" {
				out = append(out, part)
			}
			start = i + 1
		}
	}
	return out
}
