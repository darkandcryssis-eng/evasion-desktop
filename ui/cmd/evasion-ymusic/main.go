// Command evasion-ymusic runs the optional Yandex Music helper as a separate,
// non-privileged process outside the elevated Evasion.exe binary (P2.13).
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	fkcapp "github.com/fitting-1c/evasion-ui/internal/fkc/app"
	fkcassets "github.com/fitting-1c/evasion-ui/internal/fkc/assets"
	"github.com/fitting-1c/evasion-ui/internal/fkc/ipc"
	"github.com/fitting-1c/evasion-ui/internal/fkc/store"
)

const helperVersion = "v2.3.9+evasion-helper"

func main() {
	install := flag.Bool("install", false, "install or update the Yandex Music patch on start")
	remove := flag.Bool("remove", false, "remove the Yandex Music patch and exit")
	flag.Parse()

	store.MigrateLegacy()
	core := fkcapp.New(helperVersion, string(fkcassets.InjectJS), store.Open())

	if *remove {
		core.RemovePatch()
		fmt.Println("evasion-ymusic: patch removed")
		return
	}
	if *install && fkcapp.PatchProblem(core.PatchState()) {
		core.InstallPatch()
	}

	var mirrors []string
	if core.PatchState() == fkcapp.PatchOK {
		store.RemoveLegacy()
	} else {
		mirrors = append(mirrors, store.LegacyDir())
	}

	stop, err := ipc.Serve(store.Dir(), core, mirrors...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evasion-ymusic: failed to start IPC server: %v\n", err)
		os.Exit(1)
	}
	defer stop()

	fmt.Println("evasion-ymusic: running non-privileged helper (Ctrl+C to stop)")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
