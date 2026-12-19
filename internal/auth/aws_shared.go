package auth

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// loadAWSSharedCredentials parses a standard AWS shared credentials INI file
// (AWS_SHARED_CREDENTIALS_FILE or ~/.aws/credentials) for the given profile.
func loadAWSSharedCredentials(profile string) (*S3Credentials, string, error) {
	if profile == "" {
		profile = firstNonEmpty(os.Getenv("AWS_PROFILE"), os.Getenv("AWS_DEFAULT_PROFILE"), "default")
	}
	path := strings.TrimSpace(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"))
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return nil, "", os.ErrNotExist
		}
		path = filepath.Join(home, ".aws", "credentials")
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, path, err
	}
	defer f.Close()

	var (
		inSection bool
		ak, sk    string
		st        string
		region    string
		endpoint  string
	)

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			sec = strings.TrimPrefix(sec, "profile ")
			sec = strings.TrimSpace(sec)
			inSection = (sec == profile)
			continue
		}
		if !inSection {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
		switch k {
		case "aws_access_key_id":
			ak = v
		case "aws_secret_access_key":
			sk = v
		case "aws_session_token":
			st = v
		case "region":
			region = v
		case "endpoint_url":
			endpoint = v
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, path, err
	}
	if ak == "" || sk == "" {
		return nil, path, os.ErrNotExist
	}
	return &S3Credentials{
		AccessKeyID:     ak,
		SecretAccessKey: sk,
		SessionToken:    st,
		Region:          region,
		EndpointURL:     endpoint,
		Source:          "aws-shared-credentials:" + profile,
	}, path, nil
}
