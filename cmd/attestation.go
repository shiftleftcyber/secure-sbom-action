package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	signAttestationPath   = "api/v2/attestations/sign"
	verifyAttestationPath = "api/v2/attestations/verify"
)

// Verification failures: the request was fine but the attestation did not
// verify. Any other API error is reported as a request failure.
var attestationFailureCodes = map[string]bool{
	"invalid_envelope":            true,
	"key_mismatch":                true,
	"signature_invalid":           true,
	"payload_not_canonical":       true,
	"invalid_statement":           true,
	"unsupported_predicate_type":  true,
	"subject_mismatch":            true,
	"predicate_signature_invalid": true,
}

type attestationSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type signAttestationResponse struct {
	Attestation        json.RawMessage `json:"attestation"`
	PredicateType      string          `json:"predicate_type"`
	PredicateSignature struct {
		Mode  string `json:"mode"`
		Value string `json:"value,omitempty"`
	} `json:"predicate_signature"`
	KeyID           string `json:"key_id"`
	StatementSHA256 string `json:"statement_sha256"`
}

type verifyAttestationResponse struct {
	Verified       bool               `json:"verified"`
	KeyID          string             `json:"key_id"`
	KeyType        string             `json:"key_type"`
	PredicateType  string             `json:"predicate_type"`
	MatchedSubject attestationSubject `json:"matched_subject"`
	Checks         struct {
		Signature          string `json:"signature"`
		PayloadCanonical   string `json:"payload_canonical"`
		SubjectMatch       string `json:"subject_match"`
		PredicateSignature string `json:"predicate_signature"`
	} `json:"checks"`
	StatementSHA256 string `json:"statement_sha256"`
}

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// runAttestation signs or verifies an attestation.
func runAttestation(opts RunOptions, client HTTPClient) error {
	if opts.Action == ActionSignAttestation {
		return signAttestation(opts, client)
	}
	return verifyAttestation(opts, client)
}

func signAttestation(opts RunOptions, client HTTPClient) error {
	sbom, err := os.ReadFile(opts.SBOMFilePath)
	if err != nil {
		return fmt.Errorf("failed to read sbom file: %w", err)
	}
	if !json.Valid(sbom) {
		return fmt.Errorf("sbom file %s is not valid JSON", opts.SBOMFilePath)
	}
	digest, err := resolveDigest(opts.SubjectDigest, opts.ArtifactFile)
	if err != nil {
		return err
	}

	payload := map[string]interface{}{
		"key_id":  opts.SigningKeyID,
		"subject": []attestationSubject{{Name: opts.SubjectName, Digest: map[string]string{"sha256": digest}}},
		"sbom":    json.RawMessage(sbom),
	}
	if opts.PredicateSignature != "" {
		payload["predicate_signature"] = opts.PredicateSignature
	}

	fmt.Printf("Signing attestation for %s (sha256 %s)\n", opts.SubjectName, digest)
	status, body, err := postJSON(client, opts, signAttestationPath, payload)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("API error (%d): %s", status, describeAPIError(body))
	}

	var resp signAttestationResponse
	if err := json.Unmarshal(body, &resp); err != nil || len(resp.Attestation) == 0 {
		return fmt.Errorf("unexpected attestation sign response: %s", string(body))
	}

	output := opts.AttestationFile
	if output == "" {
		output = attestationOutputPath(opts.SBOMFilePath)
	}
	// Write the envelope exactly as returned: the signature covers its payload.
	if err := os.WriteFile(output, append(resp.Attestation, '\n'), 0o644); err != nil {
		return fmt.Errorf("failed to write attestation file: %w", err)
	}

	outputs := map[string]string{
		"attestation_file": output,
		"statement_sha256": resp.StatementSHA256,
		"subject_digest":   digest,
	}
	fmt.Println("Attestation signed successfully →", output)
	fmt.Println("  predicate type:  ", resp.PredicateType)
	fmt.Println("  SBOM signature:  ", resp.PredicateSignature.Mode)
	fmt.Println("  statement_sha256:", resp.StatementSHA256)

	if resp.PredicateSignature.Mode == "detached" && resp.PredicateSignature.Value != "" {
		sigPath := strings.TrimSuffix(output, ".json") + ".predicate-signature"
		if err := os.WriteFile(sigPath, []byte(resp.PredicateSignature.Value), 0o644); err != nil {
			return fmt.Errorf("failed to write detached SBOM signature: %w", err)
		}
		outputs["predicate_signature_file"] = sigPath
		fmt.Println("  detached SBOM signature →", sigPath)
	}

	return writeGitHubOutputs(opts.GitHubOutputPath, outputs)
}

func verifyAttestation(opts RunOptions, client HTTPClient) error {
	raw, err := os.ReadFile(opts.AttestationFile)
	if err != nil {
		return fmt.Errorf("failed to read attestation file: %w", err)
	}
	envelope, err := unwrapEnvelope(raw)
	if err != nil {
		return fmt.Errorf("attestation file %s: %w", opts.AttestationFile, err)
	}
	digest, err := resolveDigest(opts.ExpectedDigest, opts.ArtifactFile)
	if err != nil {
		return err
	}

	payload := map[string]interface{}{
		"key_id":          opts.SigningKeyID,
		"attestation":     envelope,
		"expected_digest": map[string]string{"sha256": digest},
	}
	if opts.PredicateSignatureFile != "" {
		sig, err := os.ReadFile(opts.PredicateSignatureFile)
		if err != nil {
			return fmt.Errorf("failed to read predicate signature file: %w", err)
		}
		payload["predicate_signature"] = strings.TrimSpace(string(sig))
	}

	fmt.Printf("Verifying attestation %s against sha256 %s\n", opts.AttestationFile, digest)
	status, body, err := postJSON(client, opts, verifyAttestationPath, payload)
	if err != nil {
		return err
	}

	if status == http.StatusBadRequest {
		var apiErr apiErrorBody
		if json.Unmarshal(body, &apiErr) == nil && attestationFailureCodes[apiErr.Code] {
			if err := writeGitHubOutputs(opts.GitHubOutputPath, map[string]string{
				"verified":          "false",
				"verification_code": apiErr.Code,
			}); err != nil {
				return err
			}
			return fmt.Errorf("attestation NOT verified: %s: %s", apiErr.Code, apiErr.Message)
		}
	}
	if status != http.StatusOK {
		return fmt.Errorf("API error (%d): %s", status, describeAPIError(body))
	}

	var resp verifyAttestationResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("unexpected attestation verify response: %s", string(body))
	}
	if !resp.Verified {
		return fmt.Errorf("attestation NOT verified: %s", string(body))
	}

	fmt.Println("Attestation verified ✓")
	fmt.Printf("  artifact:            %s (sha256 %s)\n", resp.MatchedSubject.Name, resp.MatchedSubject.Digest["sha256"])
	fmt.Printf("  key:                 %s (%s)\n", resp.KeyID, resp.KeyType)
	fmt.Printf("  predicate type:      %s\n", resp.PredicateType)
	fmt.Printf("  signature:           %s\n", resp.Checks.Signature)
	fmt.Printf("  payload canonical:   %s\n", resp.Checks.PayloadCanonical)
	fmt.Printf("  subject match:       %s\n", resp.Checks.SubjectMatch)
	fmt.Printf("  predicate signature: %s\n", resp.Checks.PredicateSignature)
	fmt.Printf("  statement_sha256:    %s\n", resp.StatementSHA256)

	return writeGitHubOutputs(opts.GitHubOutputPath, map[string]string{
		"verified":          "true",
		"verification_code": "",
		"statement_sha256":  resp.StatementSHA256,
		"subject_digest":    digest,
	})
}

func postJSON(client HTTPClient, opts RunOptions, path string, payload interface{}) (int, []byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	endpoint := strings.TrimRight(opts.SecureSBOMAPIURL, "/") + "/" + path
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", opts.SecureSBOMAPIKey)

	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to read response: %w", err)
	}
	return resp.StatusCode, body, nil
}

// resolveDigest returns the given sha256 hex digest, or hashes the artifact.
func resolveDigest(digest, artifact string) (string, error) {
	if digest != "" {
		return digest, nil
	}
	f, err := os.Open(artifact)
	if err != nil {
		return "", fmt.Errorf("failed to open artifact file: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("failed to hash artifact file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unwrapEnvelope accepts a DSSE envelope, or a full sign response containing
// one under "attestation", and returns the envelope JSON unchanged.
func unwrapEnvelope(raw []byte) (json.RawMessage, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("not a JSON object: %w", err)
	}
	if inner, ok := probe["attestation"]; ok {
		if _, hasPayload := probe["payload"]; !hasPayload {
			return inner, nil
		}
	}
	if _, ok := probe["payload"]; !ok {
		return nil, fmt.Errorf("not an attestation envelope (no payload)")
	}
	return json.RawMessage(bytes.TrimSpace(raw)), nil
}

func describeAPIError(body []byte) string {
	var apiErr apiErrorBody
	if json.Unmarshal(body, &apiErr) == nil && apiErr.Code != "" {
		return fmt.Sprintf("%s: %s", apiErr.Code, apiErr.Message)
	}
	return string(body)
}

// attestationOutputPath returns <sbom name>.attestation.json next to the SBOM.
func attestationOutputPath(sbomPath string) string {
	dir := filepath.Dir(sbomPath)
	name := filepath.Base(sbomPath)
	base := strings.TrimSuffix(name, filepath.Ext(name))
	return filepath.Join(dir, base+".attestation.json")
}

// writeGitHubOutputs appends step outputs to $GITHUB_OUTPUT when it is set.
func writeGitHubOutputs(path string, outputs map[string]string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open GITHUB_OUTPUT: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	keys := []string{"attestation_file", "predicate_signature_file", "statement_sha256", "subject_digest", "verified", "verification_code"}
	for _, k := range keys {
		v, ok := outputs[k]
		if !ok {
			continue
		}
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("output %s contains a newline", k)
		}
		if _, err := fmt.Fprintf(f, "%s=%s\n", k, v); err != nil {
			return fmt.Errorf("failed to write GITHUB_OUTPUT: %w", err)
		}
	}
	return nil
}
