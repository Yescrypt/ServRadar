package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testToken = "123456:TEST-secret_token"

// newTest returns a client of a test server and the pauses that it has made.
func newTest(t *testing.T, handler http.HandlerFunc) (*Client, *[]time.Duration) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	c, err := New(testToken, "1.0")
	if err != nil {
		t.Fatal(err)
	}
	pauses := &[]time.Duration{}
	c.base = server.URL
	c.wait = func(ctx context.Context, pause time.Duration) error {
		*pauses = append(*pauses, pause)
		return ctx.Err()
	}
	return c, pauses
}

func reply(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

// calls runs every method of the client.
func calls(ctx context.Context, c *Client) map[string]error {
	_, me := c.Me(ctx)
	_, updates := c.Updates(ctx, 1)
	_, send := c.Send(ctx, 1, "x", nil)
	return map[string]error{
		"getMe": me, "getUpdates": updates, "sendMessage": send,
		"editMessageText":     c.Edit(ctx, 1, 2, "x", nil),
		"answerCallbackQuery": c.Answer(ctx, "q", ""),
		"setMyCommands":       c.SetCommands(ctx, nil, ""),
		"deleteWebhook":       c.DeleteWebhook(ctx),
	}
}

func checkClean(t *testing.T, c *Client, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("no error")
	}
	var address *url.Error
	if errors.As(err, &address) {
		t.Error("a url.Error is inside")
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		for _, text := range []string{fmt.Sprintf("%v", e), fmt.Sprintf("%+v", e), fmt.Sprintf("%#v", e)} {
			if strings.Contains(text, "secret") || strings.Contains(text, c.base) {
				t.Errorf("leaks: %s", text)
			}
		}
	}
}

func TestNoLeakOnFailures(t *testing.T) {
	failures := map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://example.invalid"+r.URL.Path, http.StatusFound)
		},
		"broken redirect": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://[::1"+r.URL.Path)
			w.WriteHeader(http.StatusFound)
		},
		"cut answer": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			io.WriteString(w, `{"ok":`)
		},
		"closed":   func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"garbage":  reply(200, "<html>"),
		"too long": reply(200, strings.Repeat(" ", maxAnswer+1)),
		"echo":     reply(400, `{"ok":false,"error_code":400,"description":"bad `+testToken+`"}`),
	}
	for name, handler := range failures {
		t.Run(name, func(t *testing.T) {
			c, _ := newTest(t, handler)
			for _, err := range calls(context.Background(), c) {
				checkClean(t, c, err)
			}
		})
	}
	t.Run("dead server", func(t *testing.T) {
		c, pauses := newTest(t, nil)
		c.base = "http://127.0.0.1:1"
		for _, err := range calls(context.Background(), c) {
			checkClean(t, c, err)
			if !errors.Is(err, errConnect) {
				t.Error(err)
			}
		}
		if len(*pauses) != 6*maxRetries { // all but getUpdates
			t.Error("pauses:", len(*pauses))
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		c, _ := newTest(t, reply(500, ""))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for _, err := range calls(ctx, c) {
			checkClean(t, c, err)
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		}
	})
}

func TestToken(t *testing.T) {
	for _, bad := range []string{"", "secret", "12:", ":secret", "12:sec/ret", "12:secret\n"} {
		_, err := New(bad, "1")
		if err == nil || strings.Contains(err.Error(), "sec") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	c, err := New(testToken, "1")
	if err != nil {
		t.Fatal(err)
	}
	type holder struct{ c Client }
	for _, value := range []any{c, *c, holder{*c}} {
		text := fmt.Sprintf("%v %+v %#v %s", value, value, value, value)
		if strings.Contains(text, "secret") {
			t.Error(text)
		}
	}
	transport := c.http.Transport.(*http.Transport)
	if c.base != "https://api.telegram.org" || transport.Proxy != nil {
		t.Error("wrong address or a proxy")
	}
}

func TestRefusals(t *testing.T) {
	for file, status := range map[string]int{"error-401.json": 401, "error-404.json": 404} {
		data, err := os.ReadFile("../../testdata/telegram/" + file)
		if err != nil {
			t.Fatal(err)
		}
		c, pauses := newTest(t, reply(status, string(data)))
		if _, err := c.Me(context.Background()); !errors.Is(err, ErrToken) || len(*pauses) != 0 {
			t.Error(file, err)
		}
	}
	// The error page of a proxy or a broken server says nothing about the token.
	for _, page := range []string{"<html>404</html>", "", `{"message":"no route"}`} {
		c, _ := newTest(t, reply(404, page))
		var refusal *Error
		if _, err := c.Me(context.Background()); errors.Is(err, ErrToken) || !errors.As(err, &refusal) || refusal.Code != 404 {
			t.Errorf("%q: %v", page, err)
		}
	}
	c, pauses := newTest(t, reply(409, `{"ok":false,"error_code":409,"description":"Conflict"}`))
	if _, err := c.Updates(context.Background(), 0); !errors.Is(err, ErrConflict) || len(*pauses) != 0 {
		t.Error(err)
	}
	c, pauses = newTest(t, reply(400, `{"ok":false,"error_code":400,"description":"Bad\u001b Request"}`))
	var refusal *Error
	err := c.DeleteWebhook(context.Background())
	if !errors.As(err, &refusal) || refusal.Code != 400 || refusal.Description != "Bad Request" || len(*pauses) != 0 {
		t.Error(err)
	}
}

func TestRetries(t *testing.T) {
	limited := func(seconds string) string {
		return `{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":` + seconds + `}}`
	}
	send := func(c *Client) error { _, err := c.Send(context.Background(), 1, "x", nil); return err }
	me := func(c *Client) error { _, err := c.Me(context.Background()); return err }
	updates := func(c *Client) error { _, err := c.Updates(context.Background(), 0); return err }
	drop := func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	tests := []struct {
		name    string
		handler http.HandlerFunc
		call    func(*Client) error
		pauses  []time.Duration
	}{
		{"429", reply(429, limited("7")), send, []time.Duration{7e9, 7e9, 7e9}},
		{"429 too long", reply(429, limited("61")), send, nil},
		{"429 updates", reply(429, limited("7")), updates, nil},
		{"5xx", reply(502, "<html>"), send, []time.Duration{1e9, 2e9, 4e9}},
		{"5xx updates", reply(502, ""), updates, nil},
		{"broken send", drop, send, nil},
		{"broken me", drop, me, []time.Duration{1e9, 2e9, 4e9}},
	}
	for _, test := range tests {
		c, pauses := newTest(t, test.handler)
		err := test.call(c)
		if err == nil || !reflect.DeepEqual(append([]time.Duration(nil), *pauses...), test.pauses) {
			t.Error(test.name, err, *pauses)
		}
		var refusal *Error
		if test.name == "429 too long" && (!errors.As(err, &refusal) || refusal.RetryAfter != 61*time.Second) {
			t.Error(test.name, err)
		}
	}
}

func TestRequests(t *testing.T) {
	var path string
	var got map[string]any
	answer := `true`
	c, _ := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		path, got = r.URL.Path, nil
		if r.Method != "POST" || r.UserAgent() != "ServerQalqon/1.0" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong request", r.Method, r.Header)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		fmt.Fprintf(w, `{"ok":true,"result":%s}`, answer)
	})
	ctx := context.Background()
	check := func(method, want string) {
		t.Helper()
		data, _ := json.Marshal(got)
		if path != "/bot"+testToken+"/"+method || string(data) != want {
			t.Error(path, string(data))
		}
	}
	answer = `{"id":5,"is_bot":true,"username":"radar_bot"}`
	if me, err := c.Me(ctx); err != nil || me != (User{5, "radar_bot", true}) {
		t.Error(me, err)
	}
	answer = `{"message_id":9}`
	rows := [][]Button{{{Text: "a", Data: "d"}, {Text: "b", URL: "https://x"}}}
	if id, err := c.Send(ctx, 3, "<b>x</b>", rows); err != nil || id != 9 {
		t.Error(id, err)
	}
	check("sendMessage", `{"chat_id":3,"link_preview_options":{"is_disabled":true},"parse_mode":"HTML",`+
		`"reply_markup":{"inline_keyboard":[[{"callback_data":"d","text":"a"},{"text":"b","url":"https://x"}]]},"text":"\u003cb\u003ex\u003c/b\u003e"}`)
	answer = `true`
	if err := c.Edit(ctx, 3, 9, "y", nil); err != nil {
		t.Error(err)
	}
	check("editMessageText", `{"chat_id":3,"link_preview_options":{"is_disabled":true},"message_id":9,"parse_mode":"HTML","text":"y"}`)
	if err := c.Answer(ctx, "q1", "ok"); err != nil {
		t.Error(err)
	}
	check("answerCallbackQuery", `{"callback_query_id":"q1","text":"ok"}`)
	if err := c.SetCommands(ctx, []Command{{"scan", "Scan"}}, "uz"); err != nil {
		t.Error(err)
	}
	check("setMyCommands", `{"commands":[{"command":"scan","description":"Scan"}],"language_code":"uz"}`)
	if err := c.DeleteWebhook(ctx); err != nil {
		t.Error(err)
	}
	check("deleteWebhook", `{}`)
	answer = `[]`
	if _, err := c.Updates(ctx, 12); err != nil {
		t.Error(err)
	}
	check("getUpdates", `{"allowed_updates":["message","callback_query"],"limit":10,"offset":12,"timeout":50}`)
}

func TestEditNotModified(t *testing.T) {
	c, _ := newTest(t, reply(400, `{"ok":false,"error_code":400,"description":"Bad Request: message is not modified: specified new message content and reply markup are exactly the same"}`))
	if err := c.Edit(context.Background(), 1, 2, "x", nil); err != nil {
		t.Error(err)
	}
}

func TestUpdates(t *testing.T) {
	c, _ := newTest(t, reply(200, `{"ok":true,"result":[
		{"update_id":1,"message":{"message_id":2,"from":{"id":3},"chat":{"id":4,"type":"private"},"text":"/start"}},
		{"update_id":2,"message":{"message_id":2,"chat":{"id":4,"type":"channel"}}},
		{"update_id":3,"message":"strange"},
		{"update_id":4,"edited_message":{}},
		{"update_id":"five"},
		7,
		null,
		{"update_id":6,"callback_query":{"id":"q","from":{"id":3},"data":"d","message":{"message_id":8,"date":0,"chat":{"id":4,"type":"private"}}}},
		{"update_id":7,"callback_query":{"id":"q","from":{"id":3},"inline_message_id":"i"}},
		{"update_id":8,"callback_query":{"id":"q"}}
	]}`))
	got, err := c.Updates(context.Background(), 0)
	want := []Update{
		{ID: 1, Message: &Message{ID: 2, From: User{ID: 3}, ChatID: 4, Private: true, Text: "/start"}},
		{ID: 2}, {ID: 3}, {ID: 4},
		{ID: 6, Callback: &Callback{ID: "q", From: User{ID: 3}, MessageID: 8, ChatID: 4, Private: true, Data: "d"}},
		{ID: 7, Callback: &Callback{ID: "q", From: User{ID: 3}}},
		{ID: 8},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		data, _ := json.Marshal(got)
		t.Error(string(data), err)
	}
}
