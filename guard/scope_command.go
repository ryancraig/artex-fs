package guard

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/infrashift/lantern/internal/assert"
)

const maxNestedCommands = 32

// commandTargets reads the targets of a shell command and of the commands in
// its "sh -c" arguments.
func commandTargets(command string) []scopeTarget {
	var out []scopeTarget
	queue := []string{command}
	for i := 0; i < len(queue); i++ {
		if i >= maxNestedCommands {
			return append(out, scopeTarget{reason: "the command has too many nested commands"})
		}
		targets, nested := oneCommandTargets(queue[i])
		out = append(out, targets...)
		queue = append(queue, nested...)
	}
	assert.That(len(queue) > 0, "the command queue must have the first command")
	return out
}

// oneCommandTargets returns the targets of one command text and its nested
// commands. Text that the shell parser cannot read gets the plain text scan.
func oneCommandTargets(command string) (out []scopeTarget, nested []string) {
	if strings.TrimSpace(command) == "" {
		return nil, nil
	}
	tree, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return textTargets(command), nil
	}
	assert.That(tree != nil, "parsed shell tree must not be nil")
	literals := map[string][]string{}
	syntax.Walk(tree, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			out = append(out, assignsTargets(command, n.Assigns, literals)...)
			targets, inner := callTargets(command, n.Args)
			out = append(out, targets...)
			nested = append(nested, inner...)
		case *syntax.DeclClause:
			out = append(out, assignsTargets(command, n.Args, literals)...)
		case *syntax.Redirect:
			// The text of a here-document can be a script or a request.
			if n.Hdoc != nil {
				out = append(out, textTargets(sourceText(command, n.Hdoc))...)
			} else if n.Word != nil {
				out = append(out, redirectTargets(sourceText(command, n.Word))...)
			}
		case *syntax.WordIter:
			out = append(out, loopTargets(command, n, literals)...)
		}
		return true
	})
	return resolveVariables(out, literals), nested
}

// assignsTargets reads each assignment and keeps its literal value.
func assignsTargets(command string, assigns []*syntax.Assign, literals map[string][]string) []scopeTarget {
	assert.That(literals != nil, "literal map must not be nil")
	var out []scopeTarget
	for _, assign := range assigns {
		recordLiteral(literals, command, assign)
		out = append(out, assignTargets(command, assign)...)
	}
	return out
}

// loopTargets reads the values of a "for" loop and keeps the literal ones.
func loopTargets(command string, loop *syntax.WordIter, literals map[string][]string) []scopeTarget {
	assert.That(loop != nil && literals != nil, "loop and literal map must not be nil")
	var out []scopeTarget
	for _, item := range loop.Items {
		word := wordText(command, item)
		if loop.Name != nil && !strings.ContainsAny(word, "$`") {
			literals[loop.Name.Value] = append(literals[loop.Name.Value], word)
		}
		out = append(out, textTargets(word)...)
		out = append(out, addressTargets(word, true)...)
	}
	return out
}

// recordLiteral keeps the value of a variable that the shell does not expand.
func recordLiteral(literals map[string][]string, command string, assign *syntax.Assign) {
	assert.That(literals != nil, "literal map must not be nil")
	if assign == nil || assign.Name == nil || assign.Value == nil {
		return
	}
	if value := wordText(command, assign.Value); !strings.ContainsAny(value, "$`") {
		literals[assign.Name.Value] = append(literals[assign.Name.Value], value)
	}
}

// resolveVariables replaces a host such as $h with the literal values of h. It
// refuses a host that the command gets from a different source.
func resolveVariables(targets []scopeTarget, literals map[string][]string) []scopeTarget {
	assert.That(literals != nil, "literal map must not be nil")
	out := make([]scopeTarget, 0, len(targets))
	for _, target := range targets {
		if !strings.HasPrefix(target.host, "$") {
			out = append(out, target)
			continue
		}
		name := strings.Trim(target.host, "${}")
		values := literals[name]
		if len(values) == 0 {
			out = append(out, scopeTarget{reason: "the scope guard cannot read the host " + target.host + "; write the host in the command"})
			continue
		}
		for _, value := range values {
			host := textBefore(value, "/")
			if parsed, ok := hostPortTarget(host); ok {
				out = append(out, parsed)
				continue
			}
			out = append(out, scopeTarget{host: host, port: target.port})
		}
	}
	return out
}

func assignTargets(command string, assign *syntax.Assign) []scopeTarget {
	if assign == nil || assign.Value == nil {
		return nil
	}
	value := wordText(command, assign.Value)
	assert.That(len(value) <= len(command), "assigned value cannot be longer than the command")
	return append(textTargets(value), addressTargets(value, true)...)
}

// redirectTargets reads the Bash form /dev/tcp/host/port.
func redirectTargets(word string) []scopeTarget {
	assert.That(len(word) <= maxScopeFileBytes*64, "redirect word exceeds cap")
	for _, prefix := range []string{"/dev/tcp/", "/dev/udp/"} {
		_, rest, found := strings.Cut(word, prefix)
		if !found {
			continue
		}
		host, port, hasPort := strings.Cut(rest, "/")
		if !hasPort {
			return []scopeTarget{{reason: "the scope guard cannot read a /dev/tcp target"}}
		}
		if target, ok := hostPortTarget(host + ":" + strings.TrimRight(port, "\"' ")); ok {
			return []scopeTarget{target}
		}
		return []scopeTarget{{reason: "the scope guard cannot read a /dev/tcp target"}}
	}
	return textTargets(word)
}

func sourceText(command string, node syntax.Node) string {
	assert.That(node != nil, "shell node must not be nil")
	start, end := int(node.Pos().Offset()), int(node.End().Offset())
	if start < 0 || end > len(command) || start > end {
		return command
	}
	return command[start:end]
}

// wordText returns a shell word without its quotes. Expansions keep their source.
func wordText(command string, word *syntax.Word) string {
	assert.That(word != nil, "shell word must not be nil")
	var b strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(strings.ReplaceAll(p.Value, `\`, ""))
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			b.WriteString(strings.Trim(sourceText(command, p), `"`))
		default:
			b.WriteString(sourceText(command, part))
		}
	}
	return b.String()
}

func callTargets(command string, words []*syntax.Word) (out []scopeTarget, nested []string) {
	args := make([]string, 0, len(words))
	for _, word := range words {
		args = append(args, wordText(command, word))
	}
	assert.That(len(args) == len(words), "each shell word must give one argument")
	program, args := splitProgram(args)
	if isShellProgram(program) {
		nested = append(nested, args...)
	}
	previous := ""
	skip := false
	for _, arg := range args {
		if skip {
			skip = false
			continue
		}
		payload, inline := isPayloadOption(program, arg)
		if payload {
			skip = !inline
			continue
		}
		if previous == "--resolve" || previous == "--connect-to" {
			for _, part := range strings.Split(arg, ":") {
				out = append(out, addressTargets(part, true)...)
			}
		}
		out = append(out, argumentTargets(program, arg)...)
		previous = arg
	}
	return out, nested
}

func isShellProgram(name string) bool {
	switch name {
	case "sh", "bash", "dash", "zsh", "ksh", "eval":
		return true
	default:
		return false
	}
}

func argumentTargets(program, arg string) []scopeTarget {
	assert.That(len(program) <= 4096 || !isNetworkProgram(program), "network program name exceeds cap")
	out := textTargets(arg)
	if !isNetworkProgram(program) {
		return out
	}
	value := arg
	if strings.HasPrefix(arg, "-") {
		_, assigned, found := strings.Cut(arg, "=")
		if !found {
			return out
		}
		value = assigned
	}
	if isRemoteLoginProgram(program) {
		if _, host, found := strings.Cut(value, "@"); found {
			value = textBefore(host, ":")
		}
	}
	if strings.Contains(value, "://") {
		return out
	}
	for _, token := range strings.Split(value, ",") {
		out = append(out, addressTargets(token, true)...)
	}
	return out
}

// splitProgram removes wrappers such as sudo and timeout from a command.
func splitProgram(args []string) (program string, rest []string) {
	for i, arg := range args {
		name := path.Base(arg)
		if isWrapperProgram(name) || strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") || isDuration(arg) {
			continue
		}
		assert.That(i < len(args), "program index must be in range")
		return strings.ToLower(name), args[i+1:]
	}
	return "", args
}

func isDuration(arg string) bool {
	trimmed := strings.TrimRight(arg, "smhd")
	return trimmed != "" && strings.Trim(trimmed, "0123456789.") == ""
}

func isWrapperProgram(name string) bool {
	switch name {
	case "sudo", "timeout", "nice", "env", "xargs", "time", "nohup", "stdbuf", "setsid", "command", "exec", "proxychains", "proxychains4", "unbuffer":
		return true
	default:
		return false
	}
}

func isRemoteLoginProgram(name string) bool {
	switch name {
	case "ssh", "scp", "sftp", "rsync", "sshpass", "git", "ftp", "lftp", "ssh-keyscan", "ssh-copy-id":
		return true
	default:
		return false
	}
}

// isPayloadOption reports if a curl or wget option has request content. The
// content can name a different host, but the program does not connect to it.
func isPayloadOption(program, arg string) (payload, inline bool) {
	if !strings.HasPrefix(arg, "-") || (program != "curl" && program != "wget") {
		return false, false
	}
	name, _, hasValue := strings.Cut(arg, "=")
	assert.That(name != "", "option name must not be empty")
	switch name {
	case "--header", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json",
		"--form", "--form-string", "--referer", "--user-agent", "--cookie", "--user", "--post-data", "--body-data":
		return true, hasValue
	}
	// The short options of wget have different meanings.
	if program != "curl" || strings.HasPrefix(arg, "--") || len(arg) < 2 {
		return false, false
	}
	return strings.ContainsRune("HdFeAbu", rune(arg[1])), len(arg) > 2
}

// isNetworkProgram reports if the plain arguments of a program can be hosts.
func isNetworkProgram(name string) bool {
	switch name {
	case "curl", "wget", "http", "https", "httpie", "nmap", "masscan", "naabu", "rustscan", "zmap", "nuclei", "httpx", "ffuf",
		"gobuster", "feroxbuster", "dirsearch", "wfuzz", "dirb", "nikto", "sqlmap", "wpscan", "whatweb", "wafw00f", "katana",
		"subfinder", "amass", "assetfinder", "dnsx", "dnsrecon", "dnsenum", "fierce", "dig", "host", "nslookup", "drill",
		"whois", "ping", "ping6", "fping", "hping3", "arping", "traceroute", "tracepath", "mtr", "nc", "ncat", "netcat",
		"socat", "telnet", "openssl", "sslscan", "sslyze", "testssl", "testssl.sh", "ssh", "scp", "sftp", "rsync", "sshpass",
		"ssh-keyscan", "ssh-copy-id", "ssh-audit", "git", "ftp", "lftp", "hydra", "medusa", "ncrack", "crackmapexec", "netexec",
		"nxc", "smbclient", "smbmap", "enum4linux", "rpcclient", "ldapsearch", "snmpwalk", "snmpget", "onesixtyone", "psql",
		"mysql", "redis-cli", "mongosh", "mongo", "xfreerdp", "evil-winrm", "msfconsole", "grpcurl", "websocat", "arjun", "dalfox":
		return true
	default:
		return false
	}
}
