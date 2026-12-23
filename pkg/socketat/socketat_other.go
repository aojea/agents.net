// Copyright 2026 The Kubernetes Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !linux

package socketat

import (
	"context"
	"errors"
	"net"
	"time"
)

var (
	errUnsupportedOS = errors.New("socketat network namespace operations require Linux")
	// ErrHostNetNS is returned on Linux when a target network namespace matches the host network namespace.
	ErrHostNetNS = errors.New("target network namespace matches host network namespace")
)

// ListenAtPath returns an error on non-Linux platforms.
func ListenAtPath(_, _, _ string) (net.Listener, error) {
	return nil, errUnsupportedOS
}

// ListenAt returns an error on non-Linux platforms.
func ListenAt(_ int, _, _ string) (net.Listener, error) {
	return nil, errUnsupportedOS
}

// DialAtPath returns an error on non-Linux platforms.
func DialAtPath(_, _, _ string, _ time.Duration) (net.Conn, error) {
	return nil, errUnsupportedOS
}

// DialAtNonHostPathContext returns an error on non-Linux platforms.
func DialAtNonHostPathContext(_ context.Context, _ string, _, _ uint64, _, _ string) (net.Conn, error) {
	return nil, errUnsupportedOS
}

// DialAt returns an error on non-Linux platforms.
func DialAt(_ int, _, _ string, _ time.Duration) (net.Conn, error) {
	return nil, errUnsupportedOS
}

// DialAtContext returns an error on non-Linux platforms.
func DialAtContext(_ context.Context, _ int, _, _ string) (net.Conn, error) {
	return nil, errUnsupportedOS
}

// VerifyNonHostNetNSFD returns an error on non-Linux platforms.
func VerifyNonHostNetNSFD(_ int) error {
	return errUnsupportedOS
}

// StatNonHostNSPath returns an error on non-Linux platforms.
func StatNonHostNSPath(_ string) (uint64, uint64, error) {
	return 0, 0, errUnsupportedOS
}

// DoAtNonHostNSPath returns an error on non-Linux platforms.
func DoAtNonHostNSPath(_ string, _ func() error) error {
	return errUnsupportedOS
}

// DoAtNSPath returns an error on non-Linux platforms.
func DoAtNSPath(_ string, _ func() error) error {
	return errUnsupportedOS
}

// DoAtNS returns an error on non-Linux platforms.
func DoAtNS(_ int, _ func() error) error {
	return errUnsupportedOS
}
