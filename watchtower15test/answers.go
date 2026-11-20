package watchtower15test

import "encoding/json"

// Envelope builds the body of a /v1 success answer: {"data": data}.
func Envelope(data any) []byte {
	b, err := json.Marshal(map[string]any{"data": data})
	if err != nil {
		panic("watchtower15test: the data does not encode: " + err.Error())
	}
	return b
}

// Problem builds the body of a /v1 failure answer, an application/problem+json shape; queue it with the same status.
func Problem(status int, code, detail string) []byte {
	b, err := json.Marshal(map[string]any{"status": status, "code": code, "detail": detail, "request_id": "watchtower15test"})
	if err != nil {
		panic("watchtower15test: the problem does not encode: " + err.Error())
	}
	return b
}
