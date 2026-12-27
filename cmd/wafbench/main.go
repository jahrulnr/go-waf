// wafbench records traffic, builds request corpora and measures how many legitimate requests a
// WAF blocks and how many attacks it misses. See bench/README.md.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "record":
		err = cmdRecord(args)
	case "build":
		err = cmdBuild(args)
	case "cve":
		err = cmdCVE(args)
	case "explain":
		err = cmdExplain(args)
	case "learn":
		err = cmdLearn(args)
	case "train":
		err = cmdTrain(args)
	case "run":
		err = cmdRun(args)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "wafbench:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wafbench record|build|train|run|learn|cve|explain [flags]")
	os.Exit(2)
}
