package log

import (
	"encoding/json"
	"time"
)

// jsonRecord keeps optional output fields private, preserving the public Record.
type jsonRecord struct {
	Time               *time.Time     `json:"time,omitempty"`
	Level              string         `json:"level"`
	Message            string         `json:"message"`
	Fields             map[string]any `json:"fields,omitempty"`
	SerializationError string         `json:"serialization_error,omitempty"`
}

func formatJSON(record Record) string {
	output := jsonRecord{Level: record.Level, Message: record.Message, Fields: record.Fields}
	if !record.Time.IsZero() {
		output.Time = &record.Time
	}
	data, ok := marshalJSONRecord(output)
	if !ok {
		// Do not expose rejected values, error strings or recovered panic contents.
		output.Fields = nil
		output.SerializationError = "record serialization failed"
		if output.Time != nil {
			if _, err := output.Time.MarshalJSON(); err != nil {
				output.Time = nil
			}
		}
		// Only validated time and strings remain; no user-defined marshalers run.
		data, _ = json.Marshal(output)
	}
	return string(data) + "\n"
}

func marshalJSONRecord(record jsonRecord) (data []byte, ok bool) {
	defer func() {
		if recover() != nil {
			data = nil
			ok = false
		}
	}()
	var err error
	data, err = json.Marshal(record)
	return data, err == nil
}
