package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"niubwaf/internal/programupdate"
)

func main() {
	if err := programupdate.RunPublisher(os.Args[1:], os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
