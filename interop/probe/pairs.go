package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/nning/juist/internal/pairkey"
)

func readPairStore(path string) (*pairkey.Store, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	for line := range strings.Lines(string(b)) {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil {
			return nil, nil, err
		}
		s, err := pairkey.DecodeStore(raw)
		if err != nil {
			return nil, nil, err
		}
		return s, fi, nil
	}
	return nil, nil, fmt.Errorf("%s holds no store", path)
}

// pairs prints the newest generation of a pair key in use in the pairs file
// at path, zero where every pair is on the group key.
func pairs(path string) error {
	s, _, err := readPairStore(path)
	if err != nil {
		return err
	}
	newest := uint64(0)
	for _, g := range s.Generations() {
		newest = max(newest, g)
	}
	fmt.Println(newest)
	return nil
}

// pairwait waits until path holds a confirmed pair key and prints its mtime.
func pairwait(path string) error {
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		if s, fi, err := readPairStore(path); err == nil && s.Paired() {
			fmt.Printf("%.6f\n", float64(fi.ModTime().UnixNano())/1e9)
			return nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for a confirmed pair key in %s", path)
}
