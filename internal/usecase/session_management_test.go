package usecase_test

import (
	"context"
	"testing"
	"time"

	"manage/internal/domain"
	"manage/internal/usecase"
)

func newSessionUC(refreshRepo *fakeRefreshTokenRepo) *usecase.SessionManagementUseCase {
	return usecase.NewSessionManagementUseCase(refreshRepo)
}

func TestListActiveSessions_ReturnsOnlyThatUsersSessions(t *testing.T) {
	refreshRepo := newFakeRefreshTokenRepo()

	// Two sessions for user A, one for user B — ListActiveSessions("userA")
	// must return exactly 2, never user B's session.
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "s1", UserID: "userA", TokenHash: "hash:a1", ExpiresAt: time.Now().Add(time.Hour),
	})
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "s2", UserID: "userA", TokenHash: "hash:a2", ExpiresAt: time.Now().Add(time.Hour),
	})
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "s3", UserID: "userB", TokenHash: "hash:b1", ExpiresAt: time.Now().Add(time.Hour),
	})

	uc := newSessionUC(refreshRepo)

	sessions, err := uc.ListActiveSessions(context.Background(), "userA")
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("expected exactly 2 sessions for userA, got %d", len(sessions))
	}
	for _, s := range sessions {
		if s == nil {
			t.Fatal("found a nil session in the result — regression of the make([]T, n) vs make([]T, 0, n) bug")
		}
	}
}

func TestListActiveSessions_EmptyForUserWithNoSessions(t *testing.T) {
	refreshRepo := newFakeRefreshTokenRepo()
	uc := newSessionUC(refreshRepo)

	sessions, err := uc.ListActiveSessions(context.Background(), "nobody")
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(sessions) != 0 {
		t.Errorf("expected 0 sessions, got %d", len(sessions))
	}
}

func TestListActiveSessions_ExcludesRevokedAndExpired(t *testing.T) {
	refreshRepo := newFakeRefreshTokenRepo()

	revokedTime := time.Now()
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "revoked", UserID: "userA", TokenHash: "hash:revoked",
		ExpiresAt: time.Now().Add(time.Hour), RevokedAt: &revokedTime,
	})
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "expired", UserID: "userA", TokenHash: "hash:expired",
		ExpiresAt: time.Now().Add(-time.Hour), // already expired
	})
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "active", UserID: "userA", TokenHash: "hash:active",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	uc := newSessionUC(refreshRepo)

	sessions, err := uc.ListActiveSessions(context.Background(), "userA")
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected exactly 1 truly active session, got %d", len(sessions))
	}
	if sessions[0].ID != "active" {
		t.Errorf("expected the remaining session to be 'active', got %q", sessions[0].ID)
	}
}

// ---------- RevokeSession — the IDOR-prevention check ----------

func TestRevokeSession_OwnerCanRevokeTheirOwnSession(t *testing.T) {
	refreshRepo := newFakeRefreshTokenRepo()
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "s1", UserID: "userA", TokenHash: "hash:a1", ExpiresAt: time.Now().Add(time.Hour),
	})

	uc := newSessionUC(refreshRepo)

	err := uc.RevokeSession(context.Background(), usecase.RevokeSessionRequest{
		UserID: "userA", SessionID: "s1",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	sessions, _ := refreshRepo.ListActiveForUser(context.Background(), "userA")
	if len(sessions) != 0 {
		t.Error("expected the session to be revoked")
	}
}

func TestRevokeSession_CannotRevokeAnotherUsersSession(t *testing.T) {
	// This is THE critical test — an IDOR (insecure direct object
	// reference) vulnerability if it fails: userA must not be able to
	// revoke userB's session just by knowing/guessing its ID.
	refreshRepo := newFakeRefreshTokenRepo()
	_ = refreshRepo.Save(context.Background(), &usecase.RefreshToken{
		ID: "victim-session", UserID: "userB", TokenHash: "hash:b1", ExpiresAt: time.Now().Add(time.Hour),
	})

	uc := newSessionUC(refreshRepo)

	err := uc.RevokeSession(context.Background(), usecase.RevokeSessionRequest{
		UserID: "userA", SessionID: "victim-session", // userA trying to revoke userB's session
	})
	if err != domain.ErrInvalidRefreshToken {
		t.Errorf("expected the cross-user revoke attempt to be rejected, got %v", err)
	}

	// Prove userB's session is STILL alive — the attack did not succeed.
	sessions, _ := refreshRepo.ListActiveForUser(context.Background(), "userB")
	if len(sessions) != 1 {
		t.Error("userB's session should be untouched after userA's failed revoke attempt")
	}
}

func TestRevokeSession_NonexistentSessionID(t *testing.T) {
	refreshRepo := newFakeRefreshTokenRepo()
	uc := newSessionUC(refreshRepo)

	err := uc.RevokeSession(context.Background(), usecase.RevokeSessionRequest{
		UserID: "userA", SessionID: "does-not-exist",
	})
	if err != domain.ErrInvalidRefreshToken {
		t.Errorf("expected ErrInvalidRefreshToken, got %v", err)
	}
}
