// Command dwarpal is the engineer CLI.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/dwarpal-hq/dwarpal/internal/cli"
	"github.com/dwarpal-hq/dwarpal/internal/version"
)

func main() {
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println(version.Version)
		return
	}
	cfgPath := os.Getenv("DWARPAL_CONFIG") // e.g. a second login for an approver
	if cfgPath == "" {
		var err error
		if cfgPath, err = cli.DefaultConfigPath(); err != nil {
			fail(err)
		}
	}
	env := &cli.Env{
		Out:    os.Stdout,
		Config: cli.FileConfig{Path: cfgPath},
		NewAPI: func(c cli.Config) cli.API { return cli.NewClient(c.Server, c.Token, nil) },
		KeyDir: filepath.Join(filepath.Dir(cfgPath), "keys"),
		SSH:    cli.ExecSSH{},
		Now:    time.Now,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := cli.NewApp(env, cli.DefaultCommands()...).Run(ctx, os.Args[1:]); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "dwarpal:", err)
	os.Exit(1)
}
