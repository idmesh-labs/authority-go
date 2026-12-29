// Notification plugins: email, SMS, webhook and console sinks.
package idmesh

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// Message is one notification.
type Message struct {
	Channel string // email | sms | webhook
	To      string
	Subject string
	Body    string
}

// Notifier is the plugin contract for delivery channels.
type Notifier interface {
	Name() string
	Send(msg Message) error
}

// ConsoleNotifier prints messages; used in development and the demo.
type ConsoleNotifier struct{}

func (n ConsoleNotifier) Name() string { return "console" }

func (n ConsoleNotifier) Send(msg Message) error {
	fmt.Printf("[notify:%s] to=%s subject=%s\n%s\n", msg.Channel, msg.To, msg.Subject, msg.Body)
	return nil
}

// NotifyTransport is the HTTP seam of HTTP-based notifier plugins.
type NotifyTransport interface {
	Post(url string, headers map[string]string, body []byte) (int, error)
}

// NetNotifyTransport posts with net/http.
type NetNotifyTransport struct{ Client *http.Client }

func (t NetNotifyTransport) Post(url string, headers map[string]string, body []byte) (int, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, nil
}

// WebhookPayload is the JSON sent to a webhook notifier.
type WebhookPayload struct {
	Channel string `json:"channel"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// WebhookNotifier is an out-of-process plugin: any HTTP service can receive
// notifications, in any language, deployed separately.
type WebhookNotifier struct {
	URL       string
	Transport NotifyTransport
}

func (n WebhookNotifier) Name() string { return "webhook" }

func (n WebhookNotifier) Send(msg Message) error {
	body, err := json.Marshal(WebhookPayload{msg.Channel, msg.To, msg.Subject, msg.Body})
	if err != nil {
		return err
	}
	tr := n.Transport
	if tr == nil {
		tr = NetNotifyTransport{}
	}
	status, err := tr.Post(n.URL, map[string]string{"Content-Type": "application/json"}, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("idmesh: webhook returned HTTP %d", status)
	}
	return nil
}

// SmsPayload is the JSON sent to an SMS gateway.
type SmsPayload struct {
	From string `json:"from"`
	To   string `json:"to"`
	Text string `json:"text"`
}

// SmsNotifier delivers one-time codes through an HTTP SMS gateway.
type SmsNotifier struct {
	Endpoint  string
	From      string
	APIKey    string
	Transport NotifyTransport
}

func (n SmsNotifier) Name() string { return "sms" }

func (n SmsNotifier) Send(msg Message) error {
	body, err := json.Marshal(SmsPayload{From: n.From, To: msg.To, Text: msg.Body})
	if err != nil {
		return err
	}
	headers := map[string]string{"Content-Type": "application/json"}
	if n.APIKey != "" {
		headers["Authorization"] = "Bearer " + n.APIKey
	}
	tr := n.Transport
	if tr == nil {
		tr = NetNotifyTransport{}
	}
	status, err := tr.Post(n.Endpoint, headers, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("idmesh: sms gateway returned HTTP %d", status)
	}
	return nil
}

// SmtpNotifier delivers email through an SMTP server.
type SmtpNotifier struct {
	Host     string
	Port     int
	From     string
	Username string
	Password string
	StartTLS bool
	SSL      bool
}

func (n SmtpNotifier) Name() string { return "smtp" }

func (n SmtpNotifier) Send(msg Message) error {
	port := n.Port
	if port == 0 {
		port = 587
	}
	addr := fmt.Sprintf("%s:%d", n.Host, port)
	var auth smtp.Auth
	if n.Username != "" {
		auth = smtp.PlainAuth("", n.Username, n.Password, n.Host)
	}
	from, err := parseAddress(n.From)
	if err != nil {
		return err
	}
	to, err := parseAddress(msg.To)
	if err != nil {
		return err
	}
	header := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
		n.From, msg.To, strings.ReplaceAll(msg.Subject, "\r", ""))
	payload := []byte(header + msg.Body)
	if n.SSL {
		return sendSMTPSSL(addr, n.Host, auth, from, []string{to}, payload)
	}
	if n.StartTLS {
		return sendSMTPStartTLS(addr, n.Host, auth, from, []string{to}, payload)
	}
	return smtp.SendMail(addr, auth, from, []string{to}, payload)
}
