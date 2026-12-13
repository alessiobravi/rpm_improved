package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// sendTelegram posts one alert to a chat.
//
// Target is the chat id, Secret is the bot token. They are separate
// because the token belongs to the bot and the chat does not: one bot
// usually serves several chats, and putting the token in the target
// would mean repeating it in every row and redacting it everywhere.
func sendTelegram(ctx context.Context, t Target, e Event) error {
	token := strings.TrimSpace(t.Secret)
	chat := strings.TrimSpace(t.Target)
	if token == "" {
		return fmt.Errorf("this target has no bot token")
	}
	if chat == "" {
		return fmt.Errorf("this target has no chat id")
	}

	// Markdown is deliberately not used: an attack event carries paths
	// and payloads full of underscores, asterisks and brackets, and
	// Telegram refuses the whole message when they do not parse. Plain
	// text always arrives.
	var b strings.Builder
	switch e.Severity {
	case "critical":
		b.WriteString("⚠ ")
	case "warning":
		b.WriteString("⚡ ")
	}
	b.WriteString(e.Title)
	if e.Detail != "" {
		b.WriteString("\n\n")
		b.WriteString(e.Detail)
	}
	if e.Kind != "" {
		b.WriteString("\n\n(")
		b.WriteString(e.Kind)
		b.WriteString(")")
	}
	text := b.String()
	// Telegram refuses anything over 4096 characters outright.
	if len(text) > 3900 {
		text = text[:3900] + "\n… (truncated)"
	}

	body, err := json.Marshal(map[string]any{
		"chat_id":                  chat,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	url := "https://api.telegram.org/bot" + token + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		// Never the URL: it carries the bot token.
		return fmt.Errorf("could not reach Telegram: %w", redactToken(err.Error(), token))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		// Telegram says why in the body, and the reason is almost always
		// actionable: a wrong chat id, or the bot never started.
		var out struct {
			Description string `json:"description"`
		}
		_ = json.Unmarshal(msg, &out)
		if out.Description != "" {
			return fmt.Errorf("Telegram refused it: %s", out.Description)
		}
		return fmt.Errorf("Telegram answered %s", resp.Status)
	}
	return nil
}

// redactToken keeps a bot token out of an error that will be stored
// and shown in the panel.
func redactToken(s, token string) error {
	if token != "" {
		s = strings.ReplaceAll(s, token, "…")
	}
	return fmt.Errorf("%s", s)
}
