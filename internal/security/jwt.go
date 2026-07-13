package security

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// JWTGenerator implements usecase.TokenGenerator
type JWTGenerator struct {
	secret   []byte
	issuer   string
	lifetime time.Duration
}

func NewJWTGenerator(secret []byte, issuer string, lifetime time.Duration) *JWTGenerator {
	if lifetime <= 0 {
		lifetime = 24 * time.Hour
	}
	return &JWTGenerator{
		secret:   secret,
		issuer:   issuer,
		lifetime: lifetime,
	}
}

// Claims us unexported - it's an implementation detail of how we encode
// identity into the token , not something outer layers need to know about
type claims struct {
	UserID string `json:"user_id"`
	Email  string `json:"email"`
	jwt.RegisteredClaims
}

func (g *JWTGenerator) Generate(userID, email string) (string, error) {
	now := time.Now()
	c := claims{
		UserID: userID,
		Email:  email,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    g.issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(g.lifetime)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	return token.SignedString(g.secret)
}

func (g *JWTGenerator) Validate(tokenString string) (string, error) {
	token, err := jwt.ParseWithClaims(tokenString, &claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return g.secret, nil
	})

	if err != nil {
		return "", err
	}

	c, ok := token.Claims.(*claims)
	if !ok || !token.Valid {
		return "", errors.New("invalid token")
	}
	return c.UserID, nil
}
