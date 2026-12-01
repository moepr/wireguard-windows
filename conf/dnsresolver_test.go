/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2026 WireGuard LLC. All Rights Reserved.
 */

package conf

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// 验证 TXT 泛解析把第一个 '*' 替换为当前 Unix 秒级时间戳，
// 支持前缀("*.domain")与中缀("wg-*.domain")两种写法，对齐 android 端。
func TestExpandTxtWildcard(t *testing.T) {
	before := time.Now().Unix()

	cases := []struct {
		in     string
		prefix string
		suffix string
	}{
		{"*.txt.example.com", "", ".txt.example.com"},
		{"wg-*.txt.example.com", "wg-", ".txt.example.com"},
		{"a*b*txt.example.com", "a", "b*txt.example.com"}, // 只替换第一个 *
	}
	for _, c := range cases {
		got := expandTxtWildcard(c.in)
		if !strings.HasPrefix(got, c.prefix) || !strings.HasSuffix(got, c.suffix) {
			t.Errorf("expandTxtWildcard(%q) = %q, want prefix %q suffix %q", c.in, got, c.prefix, c.suffix)
			continue
		}
		mid := got[len(c.prefix) : len(got)-len(c.suffix)]
		ts, err := strconv.ParseInt(mid, 10, 64)
		if err != nil {
			t.Errorf("expandTxtWildcard(%q) middle %q is not a timestamp: %v", c.in, mid, err)
			continue
		}
		after := time.Now().Unix()
		if ts < before || ts > after {
			t.Errorf("expandTxtWildcard(%q) timestamp %d outside [%d,%d]", c.in, ts, before, after)
		}
	}
}

func TestExpandTxtWildcardNoStar(t *testing.T) {
	in := "wg.txt.example.com"
	if got := expandTxtWildcard(in); got != in {
		t.Errorf("expandTxtWildcard(%q) = %q, want unchanged", in, got)
	}
}
