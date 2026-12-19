package seal

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// IsCI reports whether the process is running in a CI or explicitly non-interactive environment.
func IsCI() bool {
	for _, k := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CIRCLECI", "GVC_NON_INTERACTIVE"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" && v != "0" && !strings.EqualFold(v, "false") {
			return true
		}
	}
	return false
}

// IsInteractiveTTY reports whether stdin is connected to an interactive terminal
// and we are not in a CI / non-interactive environment.
// os.ModeCharDevice alone is not enough because /dev/null is also a character device
// on both Linux and macOS; os.SameFile against os.DevNull rejects it reliably.
func IsInteractiveTTY() bool {
	if IsCI() {
		return false
	}
	st, err := os.Stdin.Stat()
	if err != nil || (st.Mode()&os.ModeCharDevice) == 0 {
		return false
	}
	if nullStat, err := os.Stat(os.DevNull); err == nil && os.SameFile(st, nullStat) {
		return false
	}
	return true
}

// PromptPassword reads a secret from the terminal with echo disabled (pure stdlib).
func PromptPassword(prompt string) (string, error) {
	if !IsInteractiveTTY() {
		return "", errors.New("cannot prompt for password in non-interactive environment; set GVC_PASSWORD or GVC_KEY")
	}

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		tty = os.Stdin
	} else {
		defer tty.Close()
	}

	fmt.Fprint(os.Stderr, prompt)

	disabledEcho := false
	if runtime.GOOS != "windows" {
		cmd := exec.Command("stty", "-echo")
		cmd.Stdin = tty
		if cmd.Run() == nil {
			disabledEcho = true
			defer func() {
				restore := exec.Command("stty", "echo")
				restore.Stdin = tty
				_ = restore.Run()
				fmt.Fprintln(os.Stderr)
			}()
		}
	}

	line, err := bufio.NewReader(tty).ReadString('\n')
	if !disabledEcho {
		fmt.Fprintln(os.Stderr)
	}
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// PromptNewPassword prompts twice with echo disabled to set a new repository password.
func PromptNewPassword() (string, error) {
	pw1, err := PromptPassword("Set repository password: ")
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(pw1) == "" {
		return "", errors.New("password cannot be empty")
	}
	pw2, err := PromptPassword("Confirm password: ")
	if err != nil {
		return "", err
	}
	if pw1 != pw2 {
		return "", errors.New("passwords do not match")
	}
	return pw1, nil
}
