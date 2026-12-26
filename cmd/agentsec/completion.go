package main

import (
	"fmt"
	"strings"
)

var completionCommands = []string{
	"scan", "doctor", "tools", "run", "verify", "init", "mcp", "web", "tui", "completion", "version", "help",
	"catalog", "mcpmap", "aig", "agentir", "trustgate", "preflight-detect", "agent-preflight", "preflight",
}

var scanFlags = []string{
	"--format", "--output", "--sarif-output", "--fail-on", "--policy", "--baseline", "--changed-only", "--since",
	"--annotations", "--no-annotations", "--tools", "--repo", "--trustgate-context", "--timeout", "--bin-dir", "--help",
}

func cmdCompletion(env cliEnv, args []string) int {
	usage := "Usage: agentsec completion <bash|zsh|fish|powershell>\n\nPrints a shell completion script for agentsec and its managed tools.\n"
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(env.stdout, usage)
		return 0
	}
	if len(args) != 1 {
		fmt.Fprint(env.stderr, "agentsec: completion: expected exactly one shell (bash, zsh, fish or powershell)\n\n"+usage)
		return 1
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "bash":
		fmt.Fprint(env.stdout, bashCompletion())
	case "zsh":
		fmt.Fprint(env.stdout, zshCompletion())
	case "fish":
		fmt.Fprint(env.stdout, fishCompletion())
	case "powershell", "pwsh":
		fmt.Fprint(env.stdout, powershellCompletion())
	default:
		fmt.Fprintf(env.stderr, "agentsec: completion: unsupported shell %q (use bash, zsh, fish or powershell)\n", args[0])
		return 1
	}
	return 0
}

func bashCompletion() string {
	return fmt.Sprintf(`# bash completion for agentsec
_agentsec() {
  local cur prev words cword
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  local commands="%s"
  local scan_flags="%s"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "$commands" -- "$cur") )
    return 0
  fi
  case "${COMP_WORDS[1]}" in
    scan)
      if [[ "$prev" == "--format" ]]; then
        COMPREPLY=( $(compgen -W "text json sarif" -- "$cur") )
      elif [[ "$prev" == "--fail-on" ]]; then
        COMPREPLY=( $(compgen -W "critical high medium low info none" -- "$cur") )
      elif [[ "$prev" == "--tools" ]]; then
        COMPREPLY=( $(compgen -W "agent-preflight preflight trustgate preflight-detect aig" -- "$cur") )
      elif [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "$scan_flags" -- "$cur") )
      else
        COMPREPLY=( $(compgen -d -- "$cur") )
      fi
      ;;
    completion)
      COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") )
      ;;
    run)
      COMPREPLY=( $(compgen -W "catalog incident validate-preflight pipeline" -- "$cur") )
      ;;
    mcp)
      COMPREPLY=( $(compgen -W "serve" -- "$cur") )
      ;;
  esac
}
complete -F _agentsec agentsec
`, strings.Join(completionCommands, " "), strings.Join(scanFlags, " "))
}

func zshCompletion() string {
	return fmt.Sprintf(`#compdef agentsec
# zsh completion for agentsec
_agentsec() {
  local -a commands scan_flags
  commands=(%s)
  scan_flags=(%s)
  if (( CURRENT == 2 )); then
    _describe 'command' commands
    return
  fi
  case "$words[2]" in
    scan)
      if [[ "$words[CURRENT-1]" == "--format" ]]; then
        _values 'format' text json sarif
      elif [[ "$words[CURRENT-1]" == "--fail-on" ]]; then
        _values 'fail-on' critical high medium low info none
      elif [[ "$words[CURRENT]" == -* ]]; then
        _describe 'scan flag' scan_flags
      else
        _files -/
      fi
      ;;
    completion)
      _values 'shell' bash zsh fish powershell
      ;;
    run)
      _values 'recipe' catalog incident validate-preflight pipeline
      ;;
    mcp)
      _values 'mcp command' serve
      ;;
  esac
}
compdef _agentsec agentsec
`, strings.Join(completionCommands, " "), strings.Join(scanFlags, " "))
}

func fishCompletion() string {
	var b strings.Builder
	b.WriteString("# fish completion for agentsec\n")
	b.WriteString("complete -c agentsec -f\n")
	for _, c := range completionCommands {
		fmt.Fprintf(&b, "complete -c agentsec -n '__fish_use_subcommand' -a %s\n", c)
	}
	for _, f := range scanFlags {
		fmt.Fprintf(&b, "complete -c agentsec -n '__fish_seen_subcommand_from scan' -l %s\n", strings.TrimPrefix(f, "--"))
	}
	b.WriteString("complete -c agentsec -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish powershell'\n")
	b.WriteString("complete -c agentsec -n '__fish_seen_subcommand_from run' -a 'catalog incident validate-preflight pipeline'\n")
	b.WriteString("complete -c agentsec -n '__fish_seen_subcommand_from mcp' -a 'serve'\n")
	return b.String()
}

func powershellCompletion() string {
	return fmt.Sprintf(`# PowerShell completion for agentsec
Register-ArgumentCompleter -Native -CommandName agentsec -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $commands = @(%s)
  $scanFlags = @(%s)
  $elements = $commandAst.CommandElements
  if ($elements.Count -le 2) {
    $candidates = $commands
  } else {
    switch ($elements[1].Value) {
      'scan' { $candidates = $scanFlags }
      'completion' { $candidates = @('bash', 'zsh', 'fish', 'powershell') }
      'run' { $candidates = @('catalog', 'incident', 'validate-preflight', 'pipeline') }
      'mcp' { $candidates = @('serve') }
      default { $candidates = @() }
    }
  }
  $candidates | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`, quoteList(completionCommands), quoteList(scanFlags))
}

func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = "'" + strings.ReplaceAll(it, "'", "''") + "'"
	}
	return strings.Join(quoted, ", ")
}
