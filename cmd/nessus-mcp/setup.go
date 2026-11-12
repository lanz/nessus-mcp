// Copyright (C) 2026 Lance Duvall
// Project: <https://github.com/lanz/nessus-mcp>
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/term"

	"github.com/lanz/nessus-mcp/internal/server"
)

// stdin is where setup reads its answers; tests replace it.
var stdin io.Reader = os.Stdin

// setupCmd saves a scanner's settings as a profile in the config file, after checking
// that they connect, so every MCP client can start the server without its own copy of
// the settings.
func setupCmd(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(server.Name+" setup", flag.ContinueOnError)
	profile := fs.String("profile", "default", "the profile's name: lower case letters, digits, hyphens, and underscores")
	fromEnv := fs.String("from-env", "", "take the settings from PREFIX_URL, PREFIX_ACCESS_KEY, PREFIX_SECRET_KEY, PREFIX_CA_BUNDLE, and PREFIX_INSECURE, instead of asking")
	makeDefault := fs.Bool("default", false, "make this the default profile, which the server uses when none is named")
	force := fs.Bool("force", false, "save the profile even when it doesn't connect")
	setUsage(fs, stderr, "setup [-profile NAME] [-from-env PREFIX] [-default] [-force]",
		"save a scanner's settings (its URL, API keys, and certificate) in the config file, readable only by you, "+
			"after checking that they connect. Then every MCP client can start the server with no settings of its own, "+
			"from any terminal or app. It asks for the settings, or takes them from the environment with -from-env",
		"the first profile you save is the default. Settings in the environment (NESSUS_URL and so on) take precedence "+
			"over the default profile; -profile, or NESSUS_PROFILE, picks a profile whatever the environment says. "+
			"The config file is "+settingsLocation()+", or the file NESSUS_MCP_CONFIG names")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if !profilePattern.MatchString(*profile) {
		fmt.Fprintln(stderr, "setup: -profile must be lower case letters, digits, hyphens, and underscores")
		return 2
	}
	path, err := settingsPath(getenv)
	if err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return 1
	}
	s, err := loadSettings(path)
	if err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return 1
	}
	old, existed := s.Profiles[*profile]

	var p Profile
	if *fromEnv != "" {
		if !prefixPattern.MatchString(*fromEnv) {
			fmt.Fprintln(stderr, "setup: -from-env must be upper case letters, digits, and underscores")
			return 2
		}
		if p, err = profileFromEnv(*fromEnv, getenv); err != nil {
			fmt.Fprintln(stderr, "setup:", err)
			return 1
		}
	} else {
		if !stdinIsTerminal() {
			fmt.Fprintf(stderr, "setup: it asks for the settings, so run it in a terminal; or take them from the environment with -from-env NESSUS\n")
			return 2
		}
		if p, err = askProfile(old, existed, stdout); err != nil {
			fmt.Fprintln(stderr, "setup:", err)
			return 1
		}
	}

	// Check the settings before saving them.
	values := map[string]string{
		"NESSUS_URL": p.URL, "NESSUS_ACCESS_KEY": p.AccessKey, "NESSUS_SECRET_KEY": p.SecretKey,
		"NESSUS_CA_BUNDLE": p.CABundle, "NESSUS_INSECURE": strconv.FormatBool(p.Insecure),
	}
	src := source{getenv: func(k string) string { return values[k] }, prefix: "NESSUS", profile: *profile, path: path}
	fmt.Fprintf(stdout, "Checking %s ...\n", p.URL)
	sc := connect(ctx, src, io.Discard)
	switch {
	case sc.ConfigErr != nil:
		err = sc.ConfigErr
	case sc.DetectErr != nil:
		err = sc.DetectErr
	}
	if err != nil {
		fmt.Fprintf(stdout, "✗ %v\n", err)
		if !*force {
			fmt.Fprintln(stdout, "Not saved. Fix the settings and run setup again, or save them anyway with -force.")
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "✓ connected: %s %s, as %s (%s)\n", sc.Caps.Product, sc.Caps.Version, sc.Caps.User, sc.Caps.Role)
	}
	if p.Insecure {
		fmt.Fprintln(stdout, "! TLS certificate verification is off for this profile; a CA certificate file is safer")
	}

	if s.Profiles == nil {
		s.Profiles = map[string]Profile{}
	}
	s.Profiles[*profile] = p
	if s.Default == "" || *makeDefault {
		s.Default = *profile
	}
	if err := saveSettings(path, s); err != nil {
		fmt.Fprintln(stderr, "setup:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Saved the %s profile in %s.\n\n", *profile, path)
	if s.Default == *profile {
		fmt.Fprintf(stdout, "It's the default profile, so an MCP client can start %s with no settings of its own;\n", server.Name)
		fmt.Fprintf(stdout, "`%s config` prints the entries to add. If a client's settings set NESSUS_URL, those take precedence:\n", server.Name)
		fmt.Fprintln(stdout, "remove the NESSUS_ variables from them to use this profile.")
	} else {
		fmt.Fprintf(stdout, "Use it with `%s serve -profile %s`; `%s config -profile %s` prints the entries to add.\n",
			server.Name, *profile, server.Name, *profile)
	}
	return 0
}

// profileFromEnv reads a profile's settings from the environment.
func profileFromEnv(prefix string, getenv func(string) string) (Profile, error) {
	get := func(name string) string { return strings.TrimSpace(getenv(prefix + "_" + name)) }
	p := Profile{URL: get("URL"), AccessKey: get("ACCESS_KEY"), SecretKey: get("SECRET_KEY"), CABundle: get("CA_BUNDLE")}
	var missing []string
	for name, v := range map[string]string{"URL": p.URL, "ACCESS_KEY": p.AccessKey, "SECRET_KEY": p.SecretKey} {
		if v == "" {
			missing = append(missing, prefix+"_"+name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		verb := "isn't"
		if len(missing) > 1 {
			verb = "aren't"
		}
		return p, fmt.Errorf("%s %s set in this terminal", strings.Join(missing, ", "), verb)
	}
	if v := get("INSECURE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return p, fmt.Errorf("%s_INSECURE must be true or false", prefix)
		}
		p.Insecure = b
	}
	if p.CABundle != "" {
		if abs, err := filepath.Abs(p.CABundle); err == nil {
			p.CABundle = abs
		}
	}
	return p, nil
}

// askProfile asks for a profile's settings, offering the old ones as defaults when the
// profile exists.
func askProfile(old Profile, existed bool, w io.Writer) (Profile, error) {
	in := bufio.NewReader(stdin)
	ask := func(prompt, def string) (string, error) {
		if def != "" {
			prompt += " [" + def + "]"
		}
		fmt.Fprint(w, prompt+": ")
		line, err := in.ReadString('\n')
		if err != nil && !(errors.Is(err, io.EOF) && line != "") {
			return "", fmt.Errorf("no answer: %w", err)
		}
		if v := strings.TrimSpace(line); v != "" {
			return v, nil
		}
		return def, nil
	}
	secret := func(prompt string, keep bool) (string, error) {
		if keep {
			prompt += " [Enter keeps the saved one]"
		}
		var v string
		if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			fmt.Fprint(w, prompt+": ")
			b, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(w)
			if err != nil {
				return "", err
			}
			v = strings.TrimSpace(string(b))
		} else {
			var err error
			if v, err = ask(prompt, ""); err != nil {
				return "", err
			}
		}
		return v, nil
	}

	fmt.Fprintln(w, "The scanner's API keys are in the Nessus UI, under Settings > My Account > API Keys.")
	fmt.Fprintln(w, "They're saved in a file only you can read, and never printed.")
	fmt.Fprintln(w)
	def := defaultScannerURL
	if existed && old.URL != "" {
		def = old.URL
	}
	var p Profile
	var err error
	if p.URL, err = ask("Scanner URL", def); err != nil {
		return p, err
	}
	if p.AccessKey, err = secret("Access key", existed && old.AccessKey != ""); err != nil {
		return p, err
	}
	if p.AccessKey == "" {
		p.AccessKey = old.AccessKey
	}
	if p.SecretKey, err = secret("Secret key", existed && old.SecretKey != ""); err != nil {
		return p, err
	}
	if p.SecretKey == "" {
		p.SecretKey = old.SecretKey
	}
	if p.AccessKey == "" || p.SecretKey == "" {
		return p, errors.New("both API keys are needed")
	}
	if p.CABundle, err = ask("CA certificate file (PEM) to trust, or Enter for the system's", old.CABundle); err != nil {
		return p, err
	}
	if p.CABundle != "" {
		if abs, err := filepath.Abs(p.CABundle); err == nil {
			p.CABundle = abs
		}
		return p, nil
	}
	verify := "Y/n"
	if old.Insecure {
		verify = "y/N"
	}
	answer, err := ask("Verify the scanner's TLS certificate? Say no only for a lab scanner with a self-signed certificate ("+verify+")", "")
	if err != nil {
		return p, err
	}
	switch strings.ToLower(answer) {
	case "n", "no":
		p.Insecure = true
	case "":
		p.Insecure = old.Insecure
	}
	return p, nil
}

// settingsLocation describes the default config file's location, for help.
func settingsLocation() string {
	if p, err := defaultSettingsPath(); err == nil {
		return p
	}
	return "config.json in your settings folder"
}
