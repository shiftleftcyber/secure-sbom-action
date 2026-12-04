package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "hello" hashed with sha256.
const helloSHA = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

type fakeDoer struct {
	t      *testing.T
	status int
	body   string
	gotURL string
	got    map[string]json.RawMessage
	header http.Header
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	f.gotURL = req.URL.String()
	f.header = req.Header
	b, _ := io.ReadAll(req.Body)
	if err := json.Unmarshal(b, &f.got); err != nil {
		f.t.Fatalf("request body is not JSON: %v", err)
	}
	return &http.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader(f.body)), Header: http.Header{}}, nil
}

func writeFile(t *testing.T, dir, name, data string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func attestationEnv(t *testing.T, env map[string]string) {
	t.Helper()
	clearRelevantEnv(t)
	for _, k := range []string{"ARTIFACT_FILE", "ATTESTATION_SUBJECT_NAME", "ATTESTATION_SUBJECT_DIGEST", "EXPECTED_DIGEST",
		"ATTESTATION_FILE", "PREDICATE_SIGNATURE", "PREDICATE_SIGNATURE_FILE", "GITHUB_OUTPUT"} {
		t.Setenv(k, "")
	}
	t.Setenv("SECURE_SBOM_API_KEY", "apikey")
	t.Setenv("SECURE_SBOM_SIGNING_KEY_ID", "att-key")
	for k, v := range env {
		t.Setenv(k, v)
	}
}

func TestLoadRunOptions_SignAttestation(t *testing.T) {
	attestationEnv(t, map[string]string{
		"SECURE_SBOM_ACTION": "sign_attestation",
		"SBOM_FILE":          "app.cdx.json",
		"ARTIFACT_FILE":      "target/app.jar",
	})
	opts, err := LoadRunOptionsFromEnv(nil)
	if err != nil {
		t.Fatalf("LoadRunOptionsFromEnv: %v", err)
	}
	if opts.SubjectName != "app.jar" || opts.ArtifactFile != "target/app.jar" || opts.SigningKeyID != "att-key" {
		t.Fatalf("unexpected options: %+v", opts)
	}
}

func TestLoadRunOptions_AttestationErrors(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"sign without digest source": {
			map[string]string{"SECURE_SBOM_ACTION": "sign_attestation", "SBOM_FILE": "s.json", "ATTESTATION_SUBJECT_NAME": "app"},
			"ATTESTATION_SUBJECT_DIGEST or ARTIFACT_FILE",
		},
		"sign with both digest sources": {
			map[string]string{"SECURE_SBOM_ACTION": "sign_attestation", "SBOM_FILE": "s.json", "ARTIFACT_FILE": "a", "ATTESTATION_SUBJECT_DIGEST": helloSHA},
			"not both",
		},
		"sign with digest but no name": {
			map[string]string{"SECURE_SBOM_ACTION": "sign_attestation", "SBOM_FILE": "s.json", "ATTESTATION_SUBJECT_DIGEST": helloSHA},
			"ATTESTATION_SUBJECT_NAME",
		},
		"sign with bad digest": {
			map[string]string{"SECURE_SBOM_ACTION": "sign_attestation", "SBOM_FILE": "s.json", "ATTESTATION_SUBJECT_NAME": "app", "ATTESTATION_SUBJECT_DIGEST": "abc"},
			"64 hex characters",
		},
		"sign with bad predicate signature": {
			map[string]string{"SECURE_SBOM_ACTION": "sign_attestation", "SBOM_FILE": "s.json", "ARTIFACT_FILE": "a", "PREDICATE_SIGNATURE": "both"},
			"PREDICATE_SIGNATURE",
		},
		"sign without sbom": {
			map[string]string{"SECURE_SBOM_ACTION": "sign_attestation", "ARTIFACT_FILE": "a"},
			"SBOM_FILE",
		},
		"verify without attestation file": {
			map[string]string{"SECURE_SBOM_ACTION": "verify_attestation", "ARTIFACT_FILE": "a"},
			"ATTESTATION_FILE",
		},
		"verify without digest source": {
			map[string]string{"SECURE_SBOM_ACTION": "verify_attestation", "ATTESTATION_FILE": "att.json"},
			"EXPECTED_DIGEST or ARTIFACT_FILE",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			attestationEnv(t, tc.env)
			_, err := LoadRunOptionsFromEnv(nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadRunOptions_VerifyAttestationNormalizesDigest(t *testing.T) {
	attestationEnv(t, map[string]string{
		"SECURE_SBOM_ACTION": "verify_attestation",
		"ATTESTATION_FILE":   "att.json",
		"EXPECTED_DIGEST":    "sha256:" + strings.ToUpper(helloSHA),
	})
	opts, err := LoadRunOptionsFromEnv(nil)
	if err != nil {
		t.Fatalf("LoadRunOptionsFromEnv: %v", err)
	}
	if opts.ExpectedDigest != helloSHA {
		t.Fatalf("ExpectedDigest = %q", opts.ExpectedDigest)
	}
}

func TestSignAttestation_WritesEnvelopeAndOutputs(t *testing.T) {
	dir := t.TempDir()
	sbom := writeFile(t, dir, "app.cdx.json", `{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	artifact := writeFile(t, dir, "app.jar", "hello")
	ghOut := filepath.Join(dir, "gh-output")
	envelope := `{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"att-key","sig":"MEU="}]}`

	doer := &fakeDoer{t: t, status: 200, body: `{"attestation":` + envelope + `,"predicate_type":"https://cyclonedx.org/bom","predicate_signature":{"mode":"none"},"key_id":"att-key","statement_sha256":"abc123"}`}
	opts := RunOptions{
		SecureSBOMAPIURL: "https://api.example.com/", SecureSBOMAPIKey: "apikey", SigningKeyID: "att-key",
		Action: ActionSignAttestation, SBOMFilePath: sbom, ArtifactFile: artifact, SubjectName: "app.jar", GitHubOutputPath: ghOut,
	}
	if err := run(opts, doer); err != nil {
		t.Fatalf("run: %v", err)
	}

	if doer.gotURL != "https://api.example.com/api/v2/attestations/sign" || doer.header.Get("x-api-key") != "apikey" {
		t.Fatalf("url=%s key=%s", doer.gotURL, doer.header.Get("x-api-key"))
	}
	if string(doer.got["subject"]) != `[{"name":"app.jar","digest":{"sha256":"`+helloSHA+`"}}]` {
		t.Fatalf("subject = %s", doer.got["subject"])
	}
	if string(doer.got["sbom"]) != `{"bomFormat":"CycloneDX","specVersion":"1.6"}` || doer.got["predicate_signature"] != nil {
		t.Fatalf("sbom=%s predicate_signature=%s", doer.got["sbom"], doer.got["predicate_signature"])
	}

	written, err := os.ReadFile(filepath.Join(dir, "app.cdx.attestation.json"))
	if err != nil {
		t.Fatalf("attestation not written: %v", err)
	}
	if strings.TrimSpace(string(written)) != envelope {
		t.Fatalf("envelope not written unchanged: %s", written)
	}
	out, _ := os.ReadFile(ghOut)
	for _, want := range []string{"attestation_file=" + filepath.Join(dir, "app.cdx.attestation.json"), "statement_sha256=abc123", "subject_digest=" + helloSHA} {
		if !strings.Contains(string(out), want+"\n") {
			t.Fatalf("GITHUB_OUTPUT missing %q:\n%s", want, out)
		}
	}
}

func TestSignAttestation_DetachedWritesSignatureFile(t *testing.T) {
	dir := t.TempDir()
	sbom := writeFile(t, dir, "app.spdx.json", `{"spdxVersion":"SPDX-2.3"}`)
	attPath := filepath.Join(dir, "out", "app.att.json")
	if err := os.MkdirAll(filepath.Dir(attPath), 0o755); err != nil {
		t.Fatal(err)
	}
	doer := &fakeDoer{t: t, status: 200, body: `{"attestation":{"payload":"e30="},"predicate_signature":{"mode":"detached","value":"c2ln"},"statement_sha256":"abc"}`}
	opts := RunOptions{
		SecureSBOMAPIURL: "https://api.example.com", SigningKeyID: "att-key", Action: ActionSignAttestation,
		SBOMFilePath: sbom, SubjectDigest: helloSHA, SubjectName: "app", AttestationFile: attPath, PredicateSignature: "detached",
	}
	if err := run(opts, doer); err != nil {
		t.Fatalf("run: %v", err)
	}
	if string(doer.got["predicate_signature"]) != `"detached"` {
		t.Fatalf("predicate_signature = %s", doer.got["predicate_signature"])
	}
	sig, err := os.ReadFile(filepath.Join(dir, "out", "app.att.predicate-signature"))
	if err != nil || string(sig) != "c2ln" {
		t.Fatalf("detached signature file: %q, %v", sig, err)
	}
}

func TestSignAttestation_Errors(t *testing.T) {
	dir := t.TempDir()
	sbom := writeFile(t, dir, "s.json", `{"bomFormat":"CycloneDX"}`)
	base := RunOptions{SecureSBOMAPIURL: "https://api.example.com", SigningKeyID: "k", Action: ActionSignAttestation, SBOMFilePath: sbom, SubjectDigest: helloSHA, SubjectName: "app"}

	t.Run("key purpose mismatch", func(t *testing.T) {
		doer := &fakeDoer{t: t, status: 403, body: `{"code":"key_purpose_mismatch","message":"key cannot sign attestations"}`}
		err := run(base, doer)
		if err == nil || !strings.Contains(err.Error(), "key_purpose_mismatch") {
			t.Fatalf("expected key_purpose_mismatch, got %v", err)
		}
	})
	t.Run("invalid sbom json", func(t *testing.T) {
		opts := base
		opts.SBOMFilePath = writeFile(t, dir, "bad.json", "{nope")
		if err := run(opts, &fakeDoer{t: t}); err == nil {
			t.Fatal("expected error")
		}
	})
	t.Run("missing artifact", func(t *testing.T) {
		opts := base
		opts.SubjectDigest = ""
		opts.ArtifactFile = filepath.Join(dir, "missing.jar")
		if err := run(opts, &fakeDoer{t: t}); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestVerifyAttestation_Verified(t *testing.T) {
	dir := t.TempDir()
	envelope := `{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"att-key","sig":"MEU="}]}`
	// A full sign response is accepted too; its envelope is sent.
	attFile := writeFile(t, dir, "resp.json", `{"attestation":`+envelope+`,"statement_sha256":"abc"}`)
	ghOut := filepath.Join(dir, "gh-output")
	doer := &fakeDoer{t: t, status: 200, body: `{"verified":true,"key_id":"att-key","key_type":"attestation","matched_subject":{"name":"app.jar","digest":{"sha256":"` + helloSHA + `"}},"checks":{"signature":"valid","payload_canonical":"valid","subject_match":"valid","predicate_signature":"not_present"},"statement_sha256":"abc"}`}
	opts := RunOptions{
		SecureSBOMAPIURL: "https://api.example.com", SigningKeyID: "att-key", Action: ActionVerifyAttestation,
		AttestationFile: attFile, ExpectedDigest: helloSHA, GitHubOutputPath: ghOut,
	}
	if err := run(opts, doer); err != nil {
		t.Fatalf("run: %v", err)
	}
	if doer.gotURL != "https://api.example.com/api/v2/attestations/verify" {
		t.Fatalf("url = %s", doer.gotURL)
	}
	if string(doer.got["attestation"]) != envelope || string(doer.got["expected_digest"]) != `{"sha256":"`+helloSHA+`"}` {
		t.Fatalf("attestation=%s expected_digest=%s", doer.got["attestation"], doer.got["expected_digest"])
	}
	out, _ := os.ReadFile(ghOut)
	if !strings.Contains(string(out), "verified=true\n") || !strings.Contains(string(out), "statement_sha256=abc\n") {
		t.Fatalf("GITHUB_OUTPUT:\n%s", out)
	}
}

func TestVerifyAttestation_NotVerifiedFailsWithCode(t *testing.T) {
	dir := t.TempDir()
	attFile := writeFile(t, dir, "att.json", `{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`)
	artifact := writeFile(t, dir, "other.jar", "hello")
	sigFile := writeFile(t, dir, "att.predicate-signature", "c2ln\n")
	ghOut := filepath.Join(dir, "gh-output")
	doer := &fakeDoer{t: t, status: 400, body: `{"code":"subject_mismatch","message":"no subject matches the expected digest"}`}
	opts := RunOptions{
		SecureSBOMAPIURL: "https://api.example.com", SigningKeyID: "att-key", Action: ActionVerifyAttestation,
		AttestationFile: attFile, ArtifactFile: artifact, PredicateSignatureFile: sigFile, GitHubOutputPath: ghOut,
	}
	err := run(opts, doer)
	if err == nil || !strings.Contains(err.Error(), "subject_mismatch") || !strings.Contains(err.Error(), "NOT verified") {
		t.Fatalf("expected not-verified error, got %v", err)
	}
	if string(doer.got["predicate_signature"]) != `"c2ln"` {
		t.Fatalf("predicate_signature = %s", doer.got["predicate_signature"])
	}
	out, _ := os.ReadFile(ghOut)
	if !strings.Contains(string(out), "verified=false\n") || !strings.Contains(string(out), "verification_code=subject_mismatch\n") {
		t.Fatalf("GITHUB_OUTPUT:\n%s", out)
	}
}

func TestVerifyAttestation_RequestErrors(t *testing.T) {
	dir := t.TempDir()
	attFile := writeFile(t, dir, "att.json", `{"payload":"e30="}`)
	base := RunOptions{SecureSBOMAPIURL: "https://api.example.com", SigningKeyID: "k", Action: ActionVerifyAttestation, AttestationFile: attFile, ExpectedDigest: helloSHA}

	for name, resp := range map[string]struct {
		status int
		body   string
	}{
		"invalid body": {400, `{"code":"invalid_body","message":"bad"}`},
		"missing key":  {404, `{"code":"key_not_found","message":"Key not found"}`},
	} {
		t.Run(name, func(t *testing.T) {
			ghOut := filepath.Join(t.TempDir(), "out")
			opts := base
			opts.GitHubOutputPath = ghOut
			err := run(opts, &fakeDoer{t: t, status: resp.status, body: resp.body})
			if err == nil || !strings.Contains(err.Error(), "API error") {
				t.Fatalf("expected API error, got %v", err)
			}
			if out, _ := os.ReadFile(ghOut); len(out) != 0 {
				t.Fatalf("no outputs expected for a request error, got %s", out)
			}
		})
	}

	t.Run("not an envelope", func(t *testing.T) {
		opts := base
		opts.AttestationFile = writeFile(t, dir, "sbom.json", `{"bomFormat":"CycloneDX"}`)
		if err := run(opts, &fakeDoer{t: t}); err == nil || !strings.Contains(err.Error(), "not an attestation envelope") {
			t.Fatalf("expected envelope error, got %v", err)
		}
	})
}

func TestUnwrapEnvelope(t *testing.T) {
	env := `{"payload":"` + base64.StdEncoding.EncodeToString([]byte("{}")) + `"}`
	got, err := unwrapEnvelope([]byte("  " + env + "\n"))
	if err != nil || string(got) != env {
		t.Fatalf("got %s, %v", got, err)
	}
	if _, err := unwrapEnvelope([]byte("[1]")); err == nil {
		t.Fatal("expected error for non-object")
	}
}

func TestWriteGitHubOutputs_RejectsNewlines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	if err := writeGitHubOutputs(path, map[string]string{"verification_code": "a\nb=c"}); err == nil {
		t.Fatal("expected error")
	}
	if err := writeGitHubOutputs("", map[string]string{"verified": "true"}); err != nil {
		t.Fatalf("no-op expected without GITHUB_OUTPUT: %v", err)
	}
}
