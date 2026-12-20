package inventory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// SupportedNPM is the public package allowlist shared by advisory queries and
// the operator's registry catalog builder. It excludes arbitrary private names.
func SupportedNPM(pkg string) bool {
	switch pkg {
	case "crypto-js", "node-forge", "jsrsasign", "jose", "jsonwebtoken", "jws", "jwa",
		"elliptic", "bcrypt", "bcryptjs", "scrypt-js", "tweetnacl", "libsodium-wrappers",
		"@noble/hashes", "@noble/curves", "@noble/secp256k1", "@noble/ed25519", "@noble/ciphers",
		"@peculiar/x509", "@panva/jose", "@auth0/nextjs-auth0", "@aws-crypto/sha256-js":
		return true
	}
	return false
}

func npmRelease(v string) bool {
	if v == "" || len(v) > 64 || version(v) != "v"+v || semver.Prerelease("v"+v) != "" {
		return false
	}
	// npm compares major, minor and patch as JavaScript safe integers.
	for part := range strings.SplitSeq(v, ".") {
		if _, err := strconv.ParseUint(part, 10, 53); err != nil {
			return false
		}
	}
	return true
}

const publicRegistry = "https://registry.npmjs.org/"

func npmTarball(name, v string) string {
	return publicRegistry + name + "/-/" + path.Base(name) + "-" + v + ".tgz"
}

func validIntegrity(value string) bool {
	raw, ok := strings.CutPrefix(value, "sha512-")
	if !ok || len(raw) != 88 {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	return err == nil && len(decoded) == 64 && base64.StdEncoding.EncodeToString(decoded) == raw
}

var errNPMCatalog = errors.New("expected unique npm registry versions with exact public tarball URLs and SHA-512 integrity")

type npmReleaseInfo struct {
	metadata npmObject
	digest   string
}

func npmCatalog(data []byte) (map[string]npmReleaseInfo, error) {
	if data == nil {
		return nil, nil
	}
	var rows []json.RawMessage
	if len(data) > 16<<20 || json.Unmarshal(data, &rows) != nil || rows == nil || len(rows) > maxRecords {
		return nil, errNPMCatalog
	}
	versions := map[string]npmReleaseInfo{}
	for _, row := range rows {
		o, _, err := npmJSON(row, nil)
		name, v := o.text("name"), o.text("version")
		dist := o.object("dist")
		if err != nil || !SupportedNPM(name) || !npmRelease(v) || dist.text("tarball") != npmTarball(name, v) || !validIntegrity(dist.text("integrity")) {
			return nil, errNPMCatalog
		}
		key := name + "@" + v
		if _, dup := versions[key]; dup {
			return nil, errNPMCatalog
		}
		versions[key] = npmReleaseInfo{o, digest(row)}
	}
	return versions, nil
}

// FetchNPMCatalog is an explicit operator action. It accepts only allowlisted
// name@version pins. It never reads a checkout, .npmrc or registry credentials.
func FetchNPMCatalog(ctx context.Context, client *http.Client, targets []string) ([]byte, error) {
	if len(targets) == 0 || len(targets) > maxRecords {
		return nil, errNPMCatalog
	}
	urls := make([]string, len(targets))
	seen := map[string]bool{}
	for i, target := range targets {
		pos := strings.LastIndexByte(target, '@')
		if pos < 1 || !SupportedNPM(target[:pos]) || !npmRelease(target[pos+1:]) || seen[target] {
			return nil, errNPMCatalog
		}
		seen[target] = true
		urls[i] = publicRegistry + url.PathEscape(target[:pos]) + "/" + target[pos+1:]
	}
	var c http.Client
	if client != nil {
		c = *client
	}
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.Timeout == 0 || c.Timeout > 10*time.Second {
		c.Timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var records []json.RawMessage
	remaining := 16 << 20
	for i, endpoint := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, errNPMCatalog
		}
		req.Header.Set("Accept", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return nil, errors.New("npm registry request failed")
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(min(remaining, maxFile))+1))
		resp.Body.Close()
		remaining -= len(body) + 1
		if err != nil || resp.StatusCode != http.StatusOK || len(body) > maxFile || remaining < 1 {
			return nil, errors.New("invalid or oversized npm registry response")
		}
		obj, _, err := npmJSON(body, nil)
		if err != nil || obj.text("name")+"@"+obj.text("version") != targets[i] {
			return nil, errNPMCatalog
		}
		records = append(records, body)
	}
	data, err := json.Marshal(records)
	if err != nil {
		return nil, err
	}
	if _, err = npmCatalog(data); err != nil {
		return nil, err
	}
	return data, nil
}
