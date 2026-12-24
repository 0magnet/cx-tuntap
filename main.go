// Command cx-tuntap makes a TUN adapter on Linux and lets a CX program say
// what happens to each connection that comes into it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	cx "github.com/skycoin/skycoin-cx/t11-cx-command-cx"
)

const usageText = `usage: cx-tuntap [flags] [program.cx [its arguments]]

cx-tuntap makes a TUN adapter. The deny list, the allow list, the CX program
and the default say in this order what happens to a connection.
It needs CAP_NET_ADMIN.

`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "cx-tuntap:", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	flags := flag.NewFlagSet("cx-tuntap", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), usageText) //nolint:errcheck
		flags.PrintDefaults()
	}
	name := flags.String("name", "cxtun0", "name of the adapter")
	addressText := flags.String("address", "10.10.0.2/24", "address and network of the adapter")
	mtu := flags.Int("mtu", 1500, "MTU of the adapter")
	capture := flags.Bool("capture", false, "send all traffic of the machine into the adapter")
	defaultText := flags.String("default", "block", "for what nothing else decides: accept, block, or \"socks5 <address> <port>\"")
	askTimeout := flags.Duration("ask-timeout", 3*time.Second, "how long the CX program has to answer")
	enable := flags.String("enable", "", "system libraries of the CX program, as net,cipher")
	var allowed, denied prefixList
	flags.Var(&allowed, "allow", "address or network to pass on, can be given many times")
	flags.Var(&denied, "deny", "address or network to block, can be given many times")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	address, err := netip.ParsePrefix(*addressText)
	if err != nil {
		return err
	}
	defaultVerdict, err := verdictParse(strings.Fields(*defaultText))
	if err != nil {
		return fmt.Errorf("-default: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(os.Stderr, "", log.LstdFlags)
	decisions := &decider{denied: denied, allowed: allowed, defaultVerdict: defaultVerdict}

	a, err := adapterOpen(*name, address, *mtu)
	if err != nil {
		return err
	}
	defer a.close() //nolint:errcheck
	programEnded := make(chan error, 1)
	if flags.NArg() > 0 {
		decisions.program = questionerNew(os.Stdout, *askTimeout)
		go func() { programEnded <- programRun(ctx, decisions.program, *enable, flags.Args()) }()
	}
	s, err := stackStart(ctx, a, &verdictRelay{decider: decisions, log: logger})
	if err != nil {
		return err
	}
	defer s.Close()
	if *capture {
		if reversePathStrict() {
			logger.Print("warning: rp_filter is 1, so replies may be dropped. Set net.ipv4.conf.all.rp_filter to 2")
		}
		if err := a.captureStart(); err != nil {
			return err
		}
	}
	logger.Printf("the adapter %s is up at %s, capture %t", *name, address, *capture)
	select {
	case <-ctx.Done():
		return nil
	case err := <-programEnded:
		return fmt.Errorf("the CX program ended: %w", err)
	}
}

// programRun runs the CX program in this process until it ends or ctx is
// done. Its input takes the questions, and its output holds the answers.
func programRun(ctx context.Context, q *questioner, enable string, arguments []string) error {
	inputReader, inputWriter := io.Pipe()
	outputReader, outputWriter := io.Pipe()
	defer close(q.ended)
	go q.questionsWrite(ctx, inputWriter)
	outputDone := make(chan error, 1)
	go func() { outputDone <- q.outputRead(outputReader) }()
	cxArguments := []string{"--output-mode=instant"}
	if enable != "" {
		cxArguments = append(cxArguments, "--enable="+enable)
	}
	code := cx.ProgramRun(append(cxArguments, programArguments(arguments)...), cx.ProgramRunOptions{
		ProgramRunOptionsStdoutWriter: outputWriter,
		ProgramRunOptionsStderrWriter: os.Stderr,
		ProgramRunOptionsStdinReader:  inputReader,
		ProgramRunOptionsStopContext:  ctx,
	})
	_ = inputReader.Close()
	_ = outputWriter.Close()
	if err := <-outputDone; err != nil {
		return err
	}
	return fmt.Errorf("exit code %d", code)
}

// programArguments marks the arguments of the program for cx, which takes
// every other word for a source file. The program reads them without the ++.
func programArguments(words []string) []string {
	marked := []string{words[0]}
	for _, word := range words[1:] {
		if !strings.HasPrefix(word, "++") {
			word = "++" + word
		}
		marked = append(marked, word)
	}
	return marked
}
