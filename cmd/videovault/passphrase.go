package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

// ReadPassphrase prints prompt to stderr and reads a passphrase from stdin
// without echoing characters. Returns an error if the passphrase is empty.
func ReadPassphrase(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	pass, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr) // move to next line after hidden input
	if err != nil {
		return nil, fmt.Errorf("failed to read passphrase: %w", err)
	}
	if len(pass) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}
	return pass, nil
}

// ReadPassphraseConfirmed prompts for the passphrase twice and returns an
// error if the two entries do not match. Used during encode to guard against
// typos that would produce an unrecoverable ciphertext.
func ReadPassphraseConfirmed() ([]byte, error) {
	pass1, err := ReadPassphrase("Enter passphrase: ")
	if err != nil {
		return nil, err
	}
	pass2, err := ReadPassphrase("Confirm passphrase: ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pass1, pass2) {
		return nil, errors.New("passphrases do not match")
	}
	return pass1, nil
}
