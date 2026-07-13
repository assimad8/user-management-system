package security

import (
	"context"
	"fmt"
)

// ConsoleEmailSender implements usecase.EmailSender by logging to stdout.
// Swap this for a real provider (SES, SendGrid, Postmark, etc.) later —
// that's a new file implementing the same interface, zero usecase changes.
type ConsoleEmailSender struct{}

func NewConsoleEmailSender() *ConsoleEmailSender {
	return &ConsoleEmailSender{}
}

func (s *ConsoleEmailSender) SendPassswordResetEmail(ctx context.Context, toEmail, resetToken string) error {
	fmt.Printf("\n=== PASSWORD RESET EMAIL ===\nTo: %s\nReset token: %s\n============================\n\n", toEmail, resetToken)
	return nil
}

func (s *ConsoleEmailSender) SendVerificationEmail(ctx context.Context, toEmail, verificationToken string) error {
	fmt.Printf("\n=== EMAIL VERIFICATION ===\nTo: %s\nVerification token: %s\n===========================\n\n", toEmail, verificationToken)
	return nil
}
