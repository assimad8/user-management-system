package security

import "github.com/google/uuid"

// UUIDGenerator implements usecase.IDGenerator
type UUIDGenerator struct{}

func NewUUIDGenerator() *UUIDGenerator {
	return &UUIDGenerator{}
}

func (g *UUIDGenerator) Generate() string {
	return uuid.NewString()
}
