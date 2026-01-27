package main

import (
	"context"
	"errors"

	"github.com/urfave/cli/v2"
	slsStorage "github.com/zircuit-labs/l2-geth/core/sls-public/storage"
	"github.com/zircuit-labs/l2-geth/log"
)

var slsCommand = &cli.Command{
	Name:        "sls",
	Usage:       "A set of sls management commands",
	Description: "",
	Subcommands: []*cli.Command{
		{
			Name:   "migrate-db",
			Usage:  "Apply goose migrations on the configured SLS database",
			Action: migrateDB,
			Description: `
geth sls migrate-db
This command applies any goose migrations to the configured SLS database.
 `,
		},
	},
}

func migrateDB(ctx *cli.Context) error {
	if ctx.NArg() != 0 {
		log.Error("Too many arguments given")
		return errors.New("too many arguments")
	}

	log.Info("Starting sls migrate DB command.")
	config := loadBaseConfig(ctx)
	_, err := slsStorage.NewStorage(context.Background(), config.Eth.SLSConfig)
	if err != nil {
		log.Error("Creating sls storage failed", "err", err)
		return err
	}
	log.Info("Finished sls migrate DB command.")
	return nil
}
