package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// flow is one connection a program of the machine opened.
type flow struct {
	flowProtocol    string
	flowSource      netip.AddrPort
	flowDestination netip.AddrPort
}

func (f flow) String() string {
	return fmt.Sprintf("%s %s %d %s %d", f.flowProtocol,
		f.flowSource.Addr(), f.flowSource.Port(), f.flowDestination.Addr(), f.flowDestination.Port())
}

// verdictPlace is what happens to a flow.
type verdictPlace string

const (
	verdictAccept  verdictPlace = "accept"
	verdictBlock   verdictPlace = "block"
	verdictForward verdictPlace = "forward"
	verdictProcess verdictPlace = "process"
	verdictSocks5  verdictPlace = "socks5"
)

// verdict is an answer. verdictTarget is where forward, process and socks5 go.
type verdict struct {
	verdictPlace  verdictPlace
	verdictTarget netip.AddrPort
}

const (
	answerPrefix      = "@tuntap answer "
	questionsWaiting  = 1024
	programLineLength = 1024
)

// verdictParse reads what follows the number of an answer.
func verdictParse(words []string) (verdict, error) {
	if len(words) == 0 {
		return verdict{}, fmt.Errorf("the answer is empty")
	}
	place := verdictPlace(words[0])
	switch {
	case (place == verdictAccept || place == verdictBlock) && len(words) == 1:
		return verdict{verdictPlace: place}, nil
	case place == verdictProcess && len(words) == 2:
		return verdictTargetParse(place, "127.0.0.1", words[1])
	case (place == verdictForward || place == verdictSocks5) && len(words) == 3:
		return verdictTargetParse(place, words[1], words[2])
	}
	return verdict{}, fmt.Errorf("not an answer: %q", strings.Join(words, " "))
}

func verdictTargetParse(place verdictPlace, host, portText string) (verdict, error) {
	address, err := netip.ParseAddr(host)
	if err != nil {
		return verdict{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return verdict{}, fmt.Errorf("not a port: %q", portText)
	}
	return verdict{verdictPlace: place, verdictTarget: netip.AddrPortFrom(address, uint16(port))}, nil
}

// questioner asks a CX program about flows. The questions go to its input
// and the answers come in its output, in the lines of skycoin-cx-tuntap.
type questioner struct {
	questionLines chan string
	outputLog     io.Writer
	answerTimeout time.Duration

	mu         sync.Mutex
	nextNumber uint64
	waiting    map[uint64]chan verdict
	ended      chan struct{} // closed when the program is over
}

func questionerNew(outputLog io.Writer, answerTimeout time.Duration) *questioner {
	return &questioner{
		questionLines: make(chan string, questionsWaiting),
		outputLog:     outputLog,
		answerTimeout: answerTimeout,
		waiting:       map[uint64]chan verdict{},
		ended:         make(chan struct{}),
	}
}

// ask returns the answer of the program, and false when none came in time.
func (q *questioner) ask(ctx context.Context, f flow) (verdict, bool) {
	answer := make(chan verdict, 1)
	q.mu.Lock()
	q.nextNumber++
	number := q.nextNumber
	q.waiting[number] = answer
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		delete(q.waiting, number)
		q.mu.Unlock()
	}()

	if !q.lineSend(fmt.Sprintf("ask %d out %s", number, f)) {
		return verdict{}, false
	}
	timeout := time.NewTimer(q.answerTimeout)
	defer timeout.Stop()
	select {
	case v := <-answer:
		return v, true
	case <-q.ended:
	case <-timeout.C:
	case <-ctx.Done():
	}
	return verdict{}, false
}

func (q *questioner) lineSend(line string) bool {
	select {
	case q.questionLines <- line + "\n":
		return true
	default:
		return false
	}
}

// questionsWrite gives the questions to the program until ctx is done.
func (q *questioner) questionsWrite(ctx context.Context, input io.WriteCloser) {
	defer input.Close() //nolint:errcheck
	for {
		select {
		case <-ctx.Done():
			return
		case line := <-q.questionLines:
			if _, err := io.WriteString(input, line); err != nil {
				return
			}
		}
	}
}

// outputRead takes the answers out of the output. Every other line is log.
func (q *questioner) outputRead(output io.Reader) error {
	lines := bufio.NewReaderSize(output, programLineLength)
	for {
		line, long, err := lines.ReadLine()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		text, found := strings.CutPrefix(string(line), answerPrefix)
		if !found || long {
			ending := "\n"
			if long {
				ending = ""
			}
			fmt.Fprintf(q.outputLog, "%s%s", line, ending) //nolint:errcheck
			continue
		}
		q.answerTake(text)
	}
}

func (q *questioner) answerTake(text string) {
	words := strings.Fields(text)
	if len(words) == 0 {
		q.lineSend("error answer without a number")
		return
	}
	number, err := strconv.ParseUint(words[0], 10, 64)
	if err != nil {
		q.lineSend("error answer without a number")
		return
	}
	v, err := verdictParse(words[1:])
	if err != nil {
		q.lineSend(fmt.Sprintf("refused answer %d %v", number, err))
		return
	}
	q.mu.Lock()
	answer := q.waiting[number]
	delete(q.waiting, number)
	q.mu.Unlock()
	if answer == nil {
		q.lineSend(fmt.Sprintf("error answer %d no question waits", number))
		return
	}
	answer <- v
}
