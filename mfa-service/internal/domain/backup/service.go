package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/bcrypt"
)

type Code struct {
	Plain string
	Hash  string
}

type Repository interface {
	SaveCodes(ctx context.Context, userID string, hashes []string) error
	ConsumeCode(ctx context.Context, userID, hash string) (bool, error)
}

type Service struct {
	repo Repository
}

func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

func (s *Service) Generate(ctx context.Context, userID string) ([]string, error) {
	codes := make([]Code, 10)
	hashes := make([]string, 10)
	for i := range codes {
		raw := make([]byte, 5)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		plain := hex.EncodeToString(raw)
		hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		codes[i] = Code{Plain: plain, Hash: string(hash)}
		hashes[i] = string(hash)
	}
	if err := s.repo.SaveCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	plains := make([]string, 10)
	for i, c := range codes {
		plains[i] = fmt.Sprintf("%s-%s", c.Plain[:5], c.Plain[5:])
	}
	return plains, nil
}

func (s *Service) Verify(ctx context.Context, userID, inputCode string) (bool, error) {
	clean := ""
	for _, ch := range inputCode {
		if ch != '-' {
			clean += string(ch)
		}
	}
	return s.repo.ConsumeCode(ctx, userID, clean)
}
