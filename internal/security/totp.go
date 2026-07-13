package security

import (
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// PQuernaTOTPProvider implements usecase.TOTPProvider using the
// well-established pquerna/otp library — RFC 6238 TOTP, compatible
// with Google Authenticator, Authy, 1Password, etc.
type PQuernaTOTPProvider struct{}

func NewTOTPProvider() *PQuernaTOTPProvider {
	return &PQuernaTOTPProvider{}
}

func (p *PQuernaTOTPProvider) GenerateSecret() (string, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "user-management-api", // overwritten per-use via ProvisioningURI; Generate needs SOME issuer/account to build a valid key
		AccountName: "dev",
	})
	if err != nil {
		return "", err
	}
	return key.Secret(), nil
}

// ProvisioningURI builds the otpauth:// URI that a QR code encodes.
// Authenticator apps scan this to import the secret alongside a
// human-readable label (issuer + account) — this is what makes the
// resulting entry show up as "YourApp (user@email.com)" instead of a
// bare secret.
func (p *PQuernaTOTPProvider) ProvisioningURI(secret, accountEmail, issuer string) string {
	key, err := otp.NewKeyFromURL(
		"otpauth://totp/" + issuer + ":" + accountEmail +
			"?secret=" + secret + "&issuer=" + issuer,
	)
	if err != nil {
		return ""
	}
	return key.String()
}

// Validate checks a 6-digit code against the secret, allowing for
// natural clock drift between the server and the user's phone (the
// library's default Validate already tolerates a small window).
func (p *PQuernaTOTPProvider) Validate(code, secret string) bool {
	return totp.Validate(code, secret)
}
