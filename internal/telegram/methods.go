package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// User is a person or a bot.
type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	IsBot    bool   `json:"is_bot"`
}

// Update is one event. Both pointers are nil when it is nothing we can use,
// but its ID still has to be confirmed through the offset.
type Update struct {
	ID       int64
	Message  *Message
	Callback *Callback
}

// Message is a message that somebody wrote to the bot.
type Message struct {
	ID      int64
	From    User
	ChatID  int64
	Private bool // the chat type is "private"
	Text    string
}

// Callback is a pressed button. MessageID and ChatID are 0 when Telegram did
// not say which message it was.
type Callback struct {
	ID        string
	From      User
	MessageID int64
	ChatID    int64
	Private   bool
	Data      string
}

// Button is one button under a message, with Data or URL.
type Button struct {
	Text string `json:"text"`
	Data string `json:"callback_data,omitempty"`
	URL  string `json:"url,omitempty"`
}

// Command is an entry of the bot's command menu.
type Command struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

type keyboard struct {
	Rows [][]Button `json:"inline_keyboard"`
}

type textParams struct {
	ChatID    int64     `json:"chat_id"`
	MessageID int64     `json:"message_id,omitempty"`
	Text      string    `json:"text"`
	ParseMode string    `json:"parse_mode"`
	Preview   preview   `json:"link_preview_options"`
	Markup    *keyboard `json:"reply_markup,omitempty"`
}

type preview struct {
	Disabled bool `json:"is_disabled"`
}

func newText(chatID, messageID int64, html string, rows [][]Button) textParams {
	params := textParams{ChatID: chatID, MessageID: messageID, Text: html, ParseMode: "HTML", Preview: preview{true}}
	if len(rows) > 0 {
		params.Markup = &keyboard{rows}
	}
	return params
}

// Me returns the bot itself.
func (c *Client) Me(ctx context.Context) (User, error) {
	var me User
	err := c.call(ctx, "getMe", struct{}{}, &me)
	return me, err
}

// Updates waits for new events, starting at offset.
func (c *Client) Updates(ctx context.Context, offset int64) ([]Update, error) {
	params := map[string]any{
		"offset":          offset,
		"timeout":         pollSeconds,
		"limit":           10, // many huge messages at once would pass maxAnswer again and again
		"allowed_updates": []string{"message", "callback_query"},
	}
	var raw []json.RawMessage
	if err := c.call(ctx, "getUpdates", params, &raw); err != nil {
		return nil, err
	}
	updates := make([]Update, 0, len(raw))
	for _, one := range raw {
		if update, ok := parseUpdate(one); ok {
			updates = append(updates, update)
		}
	}
	return updates, nil
}

type rawMessage struct {
	ID   int64 `json:"message_id"`
	From *User `json:"from"`
	Chat *struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"chat"`
	Text string `json:"text"`
}

// parseUpdate reads the parts one by one, so that a strange one does not cost
// us the ID. Only an update without a readable ID is dropped.
func parseUpdate(data []byte) (Update, bool) {
	var head struct {
		ID       int64           `json:"update_id"`
		Message  json.RawMessage `json:"message"`
		Callback json.RawMessage `json:"callback_query"`
	}
	if json.Unmarshal(data, &head) != nil || head.ID == 0 {
		return Update{}, false
	}
	return Update{ID: head.ID, Message: parseMessage(head.Message), Callback: parseCallback(head.Callback)}, true
}

func parseMessage(data []byte) *Message {
	var m rawMessage
	if json.Unmarshal(data, &m) != nil || m.From == nil || m.Chat == nil {
		return nil
	}
	return &Message{ID: m.ID, From: *m.From, ChatID: m.Chat.ID, Private: m.Chat.Type == "private", Text: m.Text}
}

func parseCallback(data []byte) *Callback {
	var q struct {
		ID      string      `json:"id"`
		From    *User       `json:"from"`
		Message *rawMessage `json:"message"` // an inaccessible one has chat and ID, too
		Data    string      `json:"data"`
	}
	if json.Unmarshal(data, &q) != nil || q.ID == "" || q.From == nil {
		return nil
	}
	callback := &Callback{ID: q.ID, From: *q.From, Data: q.Data}
	if m := q.Message; m != nil && m.Chat != nil {
		callback.MessageID, callback.ChatID, callback.Private = m.ID, m.Chat.ID, m.Chat.Type == "private"
	}
	return callback
}

// Send writes a new message. See retryPause for when it is repeated.
func (c *Client) Send(ctx context.Context, chatID int64, html string, rows [][]Button) (int64, error) {
	var sent struct {
		ID int64 `json:"message_id"`
	}
	err := c.call(ctx, "sendMessage", newText(chatID, 0, html, rows), &sent)
	return sent.ID, err
}

// Edit replaces the text and the buttons of a message: without rows the
// buttons disappear.
func (c *Client) Edit(ctx context.Context, chatID, messageID int64, html string, rows [][]Button) error {
	err := c.call(ctx, "editMessageText", newText(chatID, messageID, html, rows), nil)
	var refusal *Error
	if errors.As(err, &refusal) && refusal.Code == http.StatusBadRequest &&
		strings.Contains(refusal.Description, "message is not modified") {
		return nil
	}
	return err
}

// Answer ends the waiting sign on a pressed button. text may be empty.
func (c *Client) Answer(ctx context.Context, callbackID, text string) error {
	params := map[string]string{"callback_query_id": callbackID, "text": text}
	return c.call(ctx, "answerCallbackQuery", params, nil)
}

// SetCommands sets the command menu for one language, or for all others when
// languageCode is empty.
func (c *Client) SetCommands(ctx context.Context, commands []Command, languageCode string) error {
	params := map[string]any{"commands": commands}
	if languageCode != "" {
		params["language_code"] = languageCode
	}
	return c.call(ctx, "setMyCommands", params, nil)
}

// DeleteWebhook lets getUpdates work again. Waiting updates are kept.
func (c *Client) DeleteWebhook(ctx context.Context) error {
	return c.call(ctx, "deleteWebhook", struct{}{}, nil)
}
