package collectclient

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/collector"
)

// The client against the real server is tested in internal/collector, which
// can start one without root. Here a fake one gives the wrong answers.

// fakeCollector answers one connection with answer and hands over the request.
func fakeCollector(t *testing.T, answer string) (socket string, request chan string) {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "c.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	request = make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn)
		request <- string(data)
		_, _ = io.WriteString(conn, answer)
	}()
	return socket, request
}

func TestRequest(t *testing.T) {
	socket, request := fakeCollector(t, `{"v":1,"ok":true,"data":[],"warnings":["w"]}`)
	ports, warnings, err := Ports(context.Background(), socket)
	if err != nil || len(ports) != 0 || len(warnings) != 1 {
		t.Errorf("got %v, %v, %v", ports, warnings, err)
	}
	if got := <-request; got != `{"v":1,"op":"ports"}` {
		t.Errorf("request %q", got)
	}
}

func TestWrongAnswers(t *testing.T) {
	tests := []struct{ name, answer, want string }{
		{"closed without an answer", ``, "EOF"},
		{"cut off", `{"v":1,"ok":true,"data":[`, "EOF"},
		{"not JSON", `hello`, "invalid character"},
		{"other version", `{"v":2,"ok":true,"data":[]}`, "version 2"},
		{"no version", `{"ok":true,"data":[]}`, "version 0"},
		{"null is not an empty list", `{"v":1,"ok":true,"data":null}`, "no data"},
		{"internal error", `{"v":1,"ok":false,"error":"internal error"}`, "internal error"},
		{"failed without a text", `{"v":1,"ok":false}`, "answered"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			socket, _ := fakeCollector(t, test.answer)
			_, _, err := Ports(context.Background(), socket)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("got %v, want %q in it", err, test.want)
			}
			if errors.Is(err, ErrBusy) || errors.Is(err, ErrNotReachable) {
				t.Errorf("%v is neither busy nor unreachable", err)
			}
		})
	}
}

func TestAnswerTooLarge(t *testing.T) {
	const answer = `{"v":1,"ok":true,"data":[]}`
	t.Cleanup(func() { maxAnswerSize = collector.MaxAnswerSize })
	for spare, wantOK := range map[int64]bool{0: true, -1: false} {
		maxAnswerSize = int64(len(answer)) + spare
		socket, _ := fakeCollector(t, answer)
		if _, _, err := Ports(context.Background(), socket); (err == nil) != wantOK {
			t.Errorf("limit of the answer size %+d: %v", spare, err)
		}
	}
}

func TestBusy(t *testing.T) {
	socket, _ := fakeCollector(t, `{"v":1,"ok":false,"error":"busy"}`)
	if _, _, err := Services(context.Background(), socket); !errors.Is(err, ErrBusy) {
		t.Errorf("got %v, want ErrBusy", err)
	}
}

func TestNotReachable(t *testing.T) {
	_, _, err := SSHConfig(context.Background(), filepath.Join(t.TempDir(), "none.sock"))
	if !errors.Is(err, ErrNotReachable) {
		t.Errorf("got %v, want ErrNotReachable", err)
	}
}

func TestContextEndsWaiting(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "c.sock")
	listener, err := net.Listen("unix", socket) // connects, but nobody answers
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, _, err := Containers(ctx, socket); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("while waiting: %v", err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Errorf("returned after %v", took)
	}

	// ctx is over before the call.
	if _, _, err := Containers(ctx, socket); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("before the call: %v", err)
	}
}
