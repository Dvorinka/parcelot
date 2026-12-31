package main

import "fmt"

func riskUsage() string {
	return `Usage: parcelot risk <package|packages|registry> ...

  parcelot risk package --subject_key <purl> [--json]
  parcelot risk packages [--q TEXT] [--signal_id ID] [--limit N] [--json]
  parcelot risk registry [--json]

Aliases for package risk, risky packages and risk-signal registry commands.`
}

func runRisk(args []string) error {
	if len(args) == 0 || (len(args) == 1 && wantsHelp(args)) {
		fmt.Print(riskUsage())
		return nil
	}
	switch args[0] {
	case "package":
		return runCatalogCommand("package", append([]string{"risk"}, args[1:]...))
	case "packages", "risky":
		return runCatalogCommand("package", append([]string{"risky"}, args[1:]...))
	case "registry":
		return runCatalogCommand("risk-signal", append([]string{"registry"}, args[1:]...))
	default:
		return &exitError{code: exitUsage, msg: fmt.Sprintf("unknown risk command %q; run `parcelot risk --help`", args[0])}
	}
}
