package store

import "encoding/base64"

func b64e(b []byte) string          { return base64.StdEncoding.EncodeToString(b) }
func b64d(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
