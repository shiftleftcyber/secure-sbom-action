package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

type Action string

const (
	ActionSignSBOM   Action = "sign_sbom"
	ActionSign       Action = "sign"
	ActionVerifySBOM Action = "verify_sbom"
	ActionVerify     Action = "verify"
	ActionSignDigest Action = "sign_digest"

	ActionSignAttestation   Action = "sign_attestation"
	ActionVerifyAttestation Action = "verify_attestation"
)

type RunOptions struct {
	SecureSBOMAPIKey string
	SecureSBOMAPIURL string
	SigningKeyID     string
	Action           Action
	SBOMFilePath     string
	Digest           string
	DigestHash       string
	UseV1API         bool

	// Attestation options.
	ArtifactFile           string // hashed for the subject (sign) or expected (verify) digest
	SubjectName            string // sign: artifact name; defaults to the artifact file name
	SubjectDigest          string // sign: artifact sha256 hex, instead of ArtifactFile
	ExpectedDigest         string // verify: artifact sha256 hex, instead of ArtifactFile
	AttestationFile        string // sign: output path; verify: input path
	PredicateSignature     string // sign: none (default), embedded or detached
	PredicateSignatureFile string // verify: detached SBOM signature file
	GitHubOutputPath       string // $GITHUB_OUTPUT, when set
}

func (o RunOptions) APIVersion() string {
	if o.UseV1API {
		return "v1"
	}
	return "v2"
}

type EnvResolver struct {
	logger func(format string, args ...any)
	getenv func(string) string
}

func NewEnvResolver(logger *log.Logger) *EnvResolver {
	logFn := func(string, ...any) {}
	if logger != nil {
		logFn = logger.Printf
	}

	return &EnvResolver{
		logger: logFn,
		getenv: os.Getenv,
	}
}

func LoadRunOptionsFromEnv(logger *log.Logger) (*RunOptions, error) {
	resolver := NewEnvResolver(logger)

	var opts RunOptions
	var errs []string

	opts.SecureSBOMAPIKey = resolver.Require(
		"SECURE_SBOM_API_KEY",
		"API_KEY",
		&errs,
	)

	opts.SecureSBOMAPIURL = resolver.Optional(
		"SECURE_SBOM_API_URL",
		"API_URL",
	)
	if opts.SecureSBOMAPIURL == "" {
		opts.SecureSBOMAPIURL = defaultGatewayURL
	}

	opts.Action = Action(resolver.Require(
		"SECURE_SBOM_ACTION",
		"ACTION",
		&errs,
	))

	if opts.Action != "" && !opts.Action.IsValid() {
		errs = append(errs,
			fmt.Sprintf("invalid action %q: must be one of %s", opts.Action, strings.Join(validActionStrings(), ", ")),
		)
	}

	if opts.Action.RequiresSigningKeyID() {
		opts.SigningKeyID = resolver.Require(
			"SECURE_SBOM_SIGNING_KEY_ID",
			"KEY_ID",
			&errs,
		)
	}

	if opts.Action.RequiresSBOMFile() {
		opts.SBOMFilePath = resolver.Require(
			"SBOM_FILE",
			"",
			&errs,
		)
	}

	if opts.Action.RequiresDigest() {
		opts.Digest = resolver.Require(
			"DIGEST",
			"",
			&errs,
		)
	}

	if opts.Action.RequiresDigest() {
		opts.DigestHash = resolver.Require(
			"DIGEST_HASH_ALGORITHM",
			"",
			&errs,
		)
	}

	if opts.Action.IsAttestation() {
		loadAttestationOptions(resolver, &opts, &errs)
	}
	opts.GitHubOutputPath = resolver.Optional("GITHUB_OUTPUT", "")

	opts.UseV1API = resolver.OptionalBool(
		"SECURE_SBOM_USE_V1_API",
		false,
		&errs,
	)

	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "; "))
	}

	return &opts, nil
}

func (r *EnvResolver) Optional(newName string, oldName string) string {
	if v := strings.TrimSpace(r.getenv(newName)); v != "" {
		return v
	}

	if oldName != "" {
		if v := strings.TrimSpace(r.getenv(oldName)); v != "" {
			r.logger("WARNING: environment variable %s is deprecated; use %s instead", oldName, newName)
			return v
		}
	}

	return ""
}

func (r *EnvResolver) OptionalBool(name string, defaultVal bool, errs *[]string) bool {
	val := r.Optional(name, "")

	if val == "" {
		return defaultVal
	}

	switch strings.ToLower(strings.TrimSpace(val)) {
	case "true", "1", "yes", "y":
		return true
	case "false", "0", "no", "n":
		return false
	default:
		if errs != nil {
			*errs = append(*errs,
				fmt.Sprintf("invalid boolean value for %s: %q (expected true/false)", name, val),
			)
		}
		return defaultVal
	}
}

func (r *EnvResolver) Require(newName string, oldName string, errs *[]string) string {
	v := r.Optional(newName, oldName)
	if v != "" {
		return v
	}

	if oldName != "" {
		*errs = append(*errs, fmt.Sprintf("missing required environment variable %s (legacy: %s)", newName, oldName))
	} else {
		*errs = append(*errs, fmt.Sprintf("missing required environment variable %s", newName))
	}

	return ""
}

func (a Action) IsValid() bool {
	switch a {
	case ActionSignSBOM, ActionSign, ActionVerifySBOM, ActionVerify, ActionSignDigest,
		ActionSignAttestation, ActionVerifyAttestation:
		return true
	default:
		return false
	}
}

// IsAttestation reports whether the action signs or verifies an attestation.
func (a Action) IsAttestation() bool {
	return a == ActionSignAttestation || a == ActionVerifyAttestation
}

// loadAttestationOptions reads and validates the attestation inputs.
func loadAttestationOptions(r *EnvResolver, opts *RunOptions, errs *[]string) {
	opts.ArtifactFile = r.Optional("ARTIFACT_FILE", "")
	opts.AttestationFile = r.Optional("ATTESTATION_FILE", "")

	if opts.Action == ActionSignAttestation {
		opts.SubjectName = r.Optional("ATTESTATION_SUBJECT_NAME", "")
		opts.SubjectDigest = normalizeDigest(r.Optional("ATTESTATION_SUBJECT_DIGEST", ""))
		opts.PredicateSignature = strings.ToLower(r.Optional("PREDICATE_SIGNATURE", ""))

		checkOneDigestSource(opts.SubjectDigest, opts.ArtifactFile, "ATTESTATION_SUBJECT_DIGEST", errs)
		if opts.SubjectName == "" {
			if opts.ArtifactFile == "" {
				*errs = append(*errs, "missing required environment variable ATTESTATION_SUBJECT_NAME (or set ARTIFACT_FILE to use its file name)")
			} else {
				opts.SubjectName = filepath.Base(opts.ArtifactFile)
			}
		}
		switch opts.PredicateSignature {
		case "", "none", "embedded", "detached":
		default:
			*errs = append(*errs, fmt.Sprintf("invalid PREDICATE_SIGNATURE %q: must be none, embedded or detached", opts.PredicateSignature))
		}
		return
	}

	opts.ExpectedDigest = normalizeDigest(r.Optional("EXPECTED_DIGEST", ""))
	opts.PredicateSignatureFile = r.Optional("PREDICATE_SIGNATURE_FILE", "")
	checkOneDigestSource(opts.ExpectedDigest, opts.ArtifactFile, "EXPECTED_DIGEST", errs)
	if opts.AttestationFile == "" {
		*errs = append(*errs, "missing required environment variable ATTESTATION_FILE")
	}
}

// checkOneDigestSource requires exactly one of a sha256 hex digest or an
// artifact file to hash.
func checkOneDigestSource(digest, artifact, name string, errs *[]string) {
	switch {
	case digest != "" && artifact != "":
		*errs = append(*errs, fmt.Sprintf("set either %s or ARTIFACT_FILE, not both", name))
	case digest == "" && artifact == "":
		*errs = append(*errs, fmt.Sprintf("missing required environment variable %s or ARTIFACT_FILE", name))
	case digest != "" && !isSHA256Hex(digest):
		*errs = append(*errs, fmt.Sprintf("invalid %s: must be a sha256 digest (64 hex characters)", name))
	}
}

func normalizeDigest(v string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "sha256:"))
}

func isSHA256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (a Action) RequiresSBOMFile() bool {
	switch a {
	case ActionSignSBOM, ActionSign, ActionVerifySBOM, ActionVerify, ActionSignAttestation:
		return true
	default:
		return false
	}
}

func (a Action) RequiresDigest() bool {
	return a == ActionSignDigest
}

func (a Action) RequiresSigningKeyID() bool {
	switch a {
	case ActionSignSBOM, ActionSign, ActionSignDigest, ActionVerifySBOM, ActionVerify,
		ActionSignAttestation, ActionVerifyAttestation:
		return true
	default:
		return false
	}
}

func validActionStrings() []string {
	return []string{
		string(ActionSignSBOM),
		string(ActionSign),
		string(ActionVerifySBOM),
		string(ActionVerify),
		string(ActionSignDigest),
		string(ActionSignAttestation),
		string(ActionVerifyAttestation),
	}
}
