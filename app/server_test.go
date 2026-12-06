package goxis

import "testing"

func TestNativeServerConfiguration(t *testing.T) {
	if _, err := New().NewNativeServer(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(WithHTTPServerConfig(HTTPServerConfig{MaxHeaderBytes: 128})).NewNativeServer(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(WithHTTPServerConfig(HTTPServerConfig{MaxHeaderBytes: -1})).NewNativeServer(); err == nil {
		t.Fatal("accepted negative limit")
	}
}
