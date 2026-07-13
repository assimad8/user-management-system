package dto

type SetupTwoFactorResponse struct {
	Secret          string `json:"secret"`
	ProvisioningURI string `json:"provisioning_uri"`
}

type ConfirmTwoFactorRequest struct {
	Code string `json:"code"`
}

type ConfirmTwoFactorResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

type DisableTwoFactorRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

type CompleteTwoFactorLoginRequest struct {
	LoginChallenge string `json:"login_challenge"`
	Code           string `json:"code"`
}
