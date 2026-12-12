// Command eriw shows and diagnoses the networking of the machine it runs on.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/justinmaks/eriw/internal/capture"
	"github.com/justinmaks/eriw/internal/collect"
	"github.com/justinmaks/eriw/internal/record"
	"github.com/justinmaks/eriw/internal/ui"
)

var version = "" // set by the release build

const usage = `eriw shows what the network on this machine is doing, and what is wrong with it.

Usage:
  eriw [flags]              watch this machine
  eriw replay FILE          open a recording made with R or --record
  eriw pcap [flags] FILE    analyse a pcap or pcapng file

Run it with sudo to see every process, container and pod, and to capture packets.

Flags:
  --interval DURATION   time between readings (default 1s)
  --capture             start packet capture immediately (needs root)
  --iface NAME          capture on one interface instead of all
  --record FILE         record the session to FILE
  --k8s-api             in a pod, name peers through the cluster API
  --no-animation        do not animate traffic (saves bandwidth on slow links)
  --version             print the version
  --local IP            with pcap: whose point of view to take (default: busiest address)

Press ? inside eriw for keys.
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "eriw:", err)
		os.Exit(1)
	}
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if b, ok := debug.ReadBuildInfo(); ok && b.Main.Version != "" {
		return b.Main.Version
	}
	return "dev"
}

func run(args []string) error {
	cfg := ui.Config{Version: buildVersion()}
	cmd := ""
	if len(args) > 0 && (args[0] == "replay" || args[0] == "pcap" || args[0] == "help" || args[0] == "version") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("eriw", flag.ContinueOnError)
	fs.Usage = func() { fmt.Print(usage) }
	var showVersion, k8s bool
	var local string
	fs.DurationVar(&cfg.Interval, "interval", time.Second, "")
	fs.BoolVar(&cfg.Capture, "capture", false, "")
	fs.StringVar(&cfg.Iface, "iface", "", "")
	fs.StringVar(&cfg.Record, "record", "", "")
	fs.BoolVar(&k8s, "k8s-api", false, "")
	fs.BoolVar(&cfg.NoAnim, "no-animation", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.StringVar(&local, "local", "", "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errors.New("see eriw --help")
	}
	switch {
	case cmd == "help":
		fmt.Print(usage)
		return nil
	case showVersion || cmd == "version":
		fmt.Printf("eriw %s %s/%s\n", buildVersion(), runtime.GOOS, runtime.GOARCH)
		return nil
	case cmd == "" && fs.NArg() > 0:
		return fmt.Errorf("unknown command %q; see eriw --help", fs.Arg(0))
	case cmd != "" && fs.NArg() != 1:
		return fmt.Errorf("%s needs exactly one file", cmd)
	case cfg.Interval < 250*time.Millisecond || cfg.Interval > time.Minute:
		return errors.New("--interval must be between 250ms and 1m")
	case cmd != "" && (cfg.Capture || cfg.Record != ""):
		return fmt.Errorf("--capture and --record need a live session, not %s", cmd)
	}
	var err error
	switch cmd {
	case "replay":
		if cfg.Frames, err = record.Read(fs.Arg(0)); err != nil {
			return err
		}
	case "pcap":
		var ip netip.Addr
		if local != "" {
			if ip, err = netip.ParseAddr(local); err != nil {
				return fmt.Errorf("--local must be an IP address: %w", err)
			}
		}
		if cfg.Frames, err = capture.ReadPcap(fs.Arg(0), ip); err != nil {
			return err
		}
	default:
		if cfg.Collector, err = collect.New(collect.Options{K8sAPI: k8s}); err != nil {
			return err
		}
	}
	return ui.Run(cfg)
}
