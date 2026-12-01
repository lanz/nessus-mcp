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

	"github.com/lanz/nessus-mcp/internal/safety"
	"github.com/lanz/nessus-mcp/internal/server"
	"github.com/lanz/nessus-mcp/internal/tools"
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
	allowWrites := fs.String("allow-writes", "", "turn the write tools on for this profile (Nessus Manager only), limited to these targets: IPs, CIDR blocks, ranges, host names, and *.domain wildcards, comma-separated")
	noWrites := fs.Bool("no-writes", false, "turn the write tools off for this profile")
	auditLog := fs.String("audit-log", "", "with -allow-writes: where the write tools record each action (default: audit.log in your settings folder)")
	setUsage(fs, stderr, "setup [-profile NAME] [-from-env PREFIX] [-allow-writes TARGETS | -no-writes] [-default] [-force]",
		"save a scanner's settings (its URL, API keys, and certificate) in the config file, readable only by you, "+
			"after checking that they connect. Then every MCP client can start the server with no settings of its own, "+
			"from any terminal or app. It asks for the settings, or takes them from the environment with -from-env",
		"the first profile you save is the default. Settings in the environment (NESSUS_URL and so on) take precedence "+
			"over the default profile; -profile, or NESSUS_PROFILE, picks a profile whatever the environment says. "+
			"The write tools are off unless you turn them on, with -allow-writes or when setup asks; running setup "+
			"again keeps a profile's write settings unless you change them. "+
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
	*allowWrites = strings.TrimSpace(*allowWrites)
	switch {
	case *allowWrites != "" && *noWrites:
		fmt.Fprintln(stderr, "setup: give -allow-writes or -no-writes, not both")
		return 2
	case *auditLog != "" && *allowWrites == "":
		fmt.Fprintln(stderr, "setup: -audit-log goes with -allow-writes")
		return 2
	case *allowWrites != "":
		if _, err := safety.ParseAllowlist(*allowWrites); err != nil {
			fmt.Fprintln(stderr, "setup: -allow-writes:", err)
			return 2
		}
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
		// With -allow-writes or -no-writes, the write tools are settled: don't ask.
		if p, err = askProfile(old, existed, stdout, *allowWrites == "" && !*noWrites); err != nil {
			fmt.Fprintln(stderr, "setup:", err)
			return 1
		}
	}
	if *fromEnv != "" {
		// Settings from the environment don't include the write tools or the folders:
		// keep the profile's.
		p.EnableWrites, p.AllowedTargets, p.AuditLog = old.EnableWrites, old.AllowedTargets, old.AuditLog
		p.ReportDirs, p.ExportDir = old.ReportDirs, old.ExportDir
	}
	switch {
	case *allowWrites != "":
		allow, _ := safety.ParseAllowlist(*allowWrites) // checked above
		p.EnableWrites, p.AllowedTargets, p.AuditLog = true, allow.String(), old.AuditLog
		if *auditLog != "" {
			if p.AuditLog, err = filepath.Abs(*auditLog); err != nil {
				p.AuditLog = *auditLog
			}
		}
	case *noWrites:
		p.EnableWrites, p.AllowedTargets, p.AuditLog = false, "", ""
	}

	// Check the settings before saving them.
	values := map[string]string{
		"NESSUS_URL": p.URL, "NESSUS_ACCESS_KEY": p.AccessKey, "NESSUS_SECRET_KEY": p.SecretKey,
		"NESSUS_CA_BUNDLE": p.CABundle, "NESSUS_INSECURE": strconv.FormatBool(p.Insecure),
	}
	src := source{getenv: func(k string) string { return values[k] }, prefix: "NESSUS", profile: *profile, path: path}
	st := styleFor(stdout)
	pass, warn, fail := st.pass("✓"), st.bold("!"), st.fail("✗")
	fmt.Fprintf(stdout, "Checking %s ...\n", p.URL)
	sc := connect(ctx, src, io.Discard)
	switch {
	case sc.ConfigErr != nil:
		err = sc.ConfigErr
	case sc.DetectErr != nil:
		err = sc.DetectErr
	}
	if err != nil {
		fmt.Fprintf(stdout, "%s %v\n", fail, err)
		if !*force {
			fmt.Fprintln(stdout, "Not saved. Fix the settings and run setup again, or save them anyway with -force.")
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "%s connected: %s %s, as %s (%s)\n", pass, sc.Caps.Product, sc.Caps.Version, sc.Caps.User, sc.Caps.Role)
	}
	if p.Insecure {
		fmt.Fprintln(stdout, warn, "TLS certificate verification is off for this profile; a CA certificate file is safer")
	}
	reportDirs := filepath.SplitList(p.ReportDirs)
	if p.ReportDirs != "" {
		fmt.Fprintf(stdout, "%s report folders: %s\n", pass, strings.Join(reportDirs, ", "))
	} else {
		fmt.Fprintln(stdout, warn, "no report folders, so the report tools may read any .nessus file")
	}
	switch dir, err := tools.ExportDir(p.ExportDir, reportDirs); {
	case err != nil:
		fmt.Fprintf(stdout, "%s export folder: %v\n", fail, err)
		if !*force {
			fmt.Fprintln(stdout, "Not saved. Fix the export folder and run setup again, or save it anyway with -force.")
			return 1
		}
	case dir == "":
		fmt.Fprintln(stdout, warn, "no export folder, so scan_export is off")
	default:
		fmt.Fprintf(stdout, "%s export folder: %s\n", pass, dir)
	}
	if p.EnableWrites {
		w := writes(source{getenv: func(k string) string {
			return map[string]string{"NESSUS_MCP_ENABLE_WRITES": "true", "NESSUS_MCP_ALLOWED_TARGETS": p.AllowedTargets,
				"NESSUS_MCP_AUDIT_LOG": p.AuditLog}[k]
		}, prefix: "NESSUS", profile: *profile, path: path, profileWrites: true})
		if w.Err != nil {
			fmt.Fprintf(stdout, "%s write tools: %v\n", fail, w.Err)
			if !*force {
				fmt.Fprintln(stdout, "Not saved. Fix the write settings and run setup again, or save them anyway with -force.")
				return 1
			}
		} else {
			fmt.Fprintf(stdout, "%s write tools: on, limited to %s; audit log %s\n", pass, w.Allow, w.Audit.Path())
		}
		if sc.Caps != nil && sc.Mode() != tools.ModeManager {
			fmt.Fprintf(stdout, "%s the write tools work only on Nessus Manager; this scanner is %s, so they won't be offered\n", warn, sc.Caps.Product)
		}
	} else {
		fmt.Fprintln(stdout, pass, "write tools: off, so the scanner is read-only")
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

// askProfile asks for a profile's settings, and for the write tools' when askWrites is
// set, offering the old ones as defaults when the profile exists.
func askProfile(old Profile, existed bool, w io.Writer, askWrites bool) (Profile, error) {
	in := bufio.NewReader(stdin)
	s := styleFor(w)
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
	// askOptional asks for a setting that may be empty: Enter keeps the saved one, and
	// "-" clears it.
	askOptional := func(prompt, def string) (string, error) {
		if def != "" {
			prompt += ", or - for none"
		}
		v, err := ask(prompt, def)
		if v == "-" {
			v = ""
		}
		return v, err
	}
	secret := func(prompt string, keep bool) (string, error) {
		if keep {
			prompt += " [Enter keeps the saved one]"
		}
		var v string
		if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			fmt.Fprint(w, prompt+": ")
			line, err := readMasked(f, w)
			fmt.Fprintln(w)
			if err != nil {
				return "", err
			}
			v = strings.TrimSpace(line)
		} else {
			var err error
			if v, err = ask(prompt, ""); err != nil {
				return "", err
			}
		}
		return v, nil
	}

	fmt.Fprintln(w, "The scanner's API keys are in the Nessus UI, under Settings > My Account > API Keys.")
	fmt.Fprintln(w, "They're saved in a file only you can read, and never printed: each character shows as *.")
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
	if p.CABundle, err = askOptional("CA certificate file (PEM) to trust, or Enter for the system's", old.CABundle); err != nil {
		return p, err
	}
	if p.CABundle != "" {
		if abs, err := filepath.Abs(p.CABundle); err == nil {
			p.CABundle = abs
		}
	} else {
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
	}
	if p.ReportDirs, p.ExportDir, err = askFolders(w, ask, askOptional, old); err != nil {
		return p, err
	}
	if !askWrites {
		return p, nil
	}

	// The write tools: off unless the answer is yes.
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The write tools create, launch, pause, resume, and stop scans, on Nessus Manager only.")
	fmt.Fprintln(w, "They're limited to the targets you list, ask you to confirm each change, and record it in an audit log.")
	choice := "y/N"
	if old.EnableWrites {
		choice = "Y/n"
	}
	answer, err := ask("Turn on the write tools ("+choice+")", "")
	if err != nil {
		return p, err
	}
	switch strings.ToLower(answer) {
	case "y", "yes":
		p.EnableWrites = true
	case "":
		p.EnableWrites = old.EnableWrites
	}
	if !p.EnableWrites {
		return p, nil
	}
	fmt.Fprintln(w, "List the targets as IPs, CIDR blocks, ranges, or host names, comma-separated; for example")
	fmt.Fprintln(w, "192.0.2.0/24, 192.0.2.1-192.0.2.20, 192.0.2.1-20, 192.0.2-3.1-20, scanner.example.com, or *.lab.example.com.")
	for {
		targets, err := ask("Targets they may scan", old.AllowedTargets)
		if err != nil {
			return p, err
		}
		allow, err := safety.ParseAllowlist(targets)
		if err != nil {
			fmt.Fprintf(w, "%s %v\n", s.fail("✗"), err)
			continue
		}
		// Save them as they were read, and say how when that isn't as typed, so a range
		// that means something else is caught now.
		if read := allow.String(); read != targets {
			fmt.Fprintf(w, "  Read as: %s\n", read)
		}
		p.AllowedTargets, p.AuditLog = allow.String(), old.AuditLog
		return p, nil
	}
}

// askFolders asks for the report folders and the export folder, asking again until
// each is a folder, and offering to create a missing one.
func askFolders(w io.Writer, ask, askOptional func(string, string) (string, error), old Profile) (string, string, error) {
	s := styleFor(w)
	sep := string(os.PathListSeparator)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "The report tools read .nessus files. Limit them to the folders you keep reports in,")
	fmt.Fprintln(w, "so they can't read .nessus files anywhere else. scan_export saves scans in one of them.")
	var reportDirs string
	for {
		answer, err := askOptional("Report folders, separated by "+sep+", or Enter for any folder", old.ReportDirs)
		if err != nil {
			return "", "", err
		}
		var dirs []string
		var bad error
		for _, d := range filepath.SplitList(answer) {
			if d = strings.TrimSpace(d); d == "" {
				continue
			}
			if d, bad = existingFolder(w, ask, d); bad != nil {
				break
			}
			dirs = append(dirs, d)
		}
		if bad != nil {
			fmt.Fprintf(w, "%s %v\n", s.fail("✗"), bad)
			continue
		}
		reportDirs = strings.Join(dirs, sep)
		break
	}
	prompt := "Export folder for scan_export, or Enter for the first report folder"
	if reportDirs == "" {
		prompt = "Export folder for scan_export, or Enter for none, which turns scan_export off"
	}
	for {
		answer, err := askOptional(prompt, old.ExportDir)
		if err != nil {
			return "", "", err
		}
		if answer == "" {
			return reportDirs, "", nil
		}
		dir, err := existingFolder(w, ask, answer)
		if err == nil {
			_, err = tools.ExportDir(dir, filepath.SplitList(reportDirs))
		}
		if err != nil {
			fmt.Fprintf(w, "%s %v\n", s.fail("✗"), err)
			continue
		}
		return reportDirs, dir, nil
	}
}

// existingFolder returns a folder's absolute path, offering to create it when it doesn't
// exist.
func existingFolder(w io.Writer, ask func(string, string) (string, error), dir string) (string, error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	info, err := os.Stat(dir)
	switch {
	case err == nil && !info.IsDir():
		return "", fmt.Errorf("%s isn't a folder", dir)
	case err == nil:
		return dir, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", err
	}
	answer, err := ask(dir+" doesn't exist. Create it (Y/n)", "")
	if err != nil {
		return "", err
	}
	if a := strings.ToLower(answer); a != "" && a != "y" && a != "yes" {
		return "", fmt.Errorf("%s doesn't exist", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	fmt.Fprintf(w, "  Created %s\n", dir)
	return dir, nil
}

// settingsLocation describes the default config file's location, for help.
func settingsLocation() string {
	if p, err := defaultSettingsPath(); err == nil {
		return p
	}
	return "config.json in your settings folder"
}
