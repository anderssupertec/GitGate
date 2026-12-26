package events

import "testing"

func TestDecodeAndValidateAccessEvent(t *testing.T) {
	data := []byte(`{
		"id": "000001",
		"targets": {
			"servers": ["server-001"],
			"tags": ["production"]
		},
		"source_ip": "203.0.113.10",
		"protocol": "tcp",
		"ports": [22, 443],
		"duration": "30m"
	}`)

	event, err := DecodeAccessEvent(data)
	if err != nil {
		t.Fatalf("DecodeAccessEvent() error = %v", err)
	}

	if err := ValidateAccessEvent(event); err != nil {
		t.Fatalf("ValidateAccessEvent() error = %v", err)
	}
}
