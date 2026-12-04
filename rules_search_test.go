package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 模拟真实场景：规则文件很大，用户新加的规则在最末尾，删除页只看前 30 条看不到。
func makeBigRuleFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "rules.conf")
	var sb strings.Builder
	// 前面塞 5000 条无关规则，模拟 ChinaList/GFWList 的海量条目
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&sb, "DOMAIN-SUFFIX,site%d.com,direct\n", i)
	}
	sb.WriteString("# 注释行，应被跳过\n\n")
	// 用户新加的、位于文件末尾的规则——正是删除页翻不到的那些
	sb.WriteString("DOMAIN-SUFFIX,org.zwanoo.android.speedtest,proxy\n")
	sb.WriteString("DOMAIN-SUFFIX,SpeedTest-Example.COM,proxy:香港\n")
	sb.WriteString("DOMAIN-KEYWORD,speedtest,proxy\n")
	sb.WriteString("FINAL,proxy\n")
	if err := os.WriteFile(p, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSearchLocalRulesFindsTailRule(t *testing.T) {
	p := makeBigRuleFile(t)

	// 核心场景：搜文件末尾的规则，删除页只看前 30 条根本找不到
	got, err := SearchLocalRules(p, "speedtest", 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("应命中 3 条 speedtest 规则，实际 %d 条: %+v", len(got), got)
	}
	// 命中项必须带真实行号（>5000，证明是文件末尾而非前 30 条）
	for _, r := range got {
		if r.Line < 5000 {
			t.Fatalf("行号不对，疑似只搜了文件头: %+v", r)
		}
	}
}

func TestSearchLocalRulesCaseInsensitive(t *testing.T) {
	p := makeBigRuleFile(t)
	// 小写关键词命中大写域名（SpeedTest-Example.COM）
	got, _ := SearchLocalRules(p, "speedtest-example", 30)
	if len(got) != 1 || got[0].Value != "SpeedTest-Example.COM" {
		t.Fatalf("大小写不敏感搜索失败: %+v", got)
	}
	// 大写关键词命中小写域名
	got, _ = SearchLocalRules(p, "SPEEDTEST", 30)
	if len(got) != 3 {
		t.Fatalf("大写关键词应命中 3 条，实际 %d", len(got))
	}
}

func TestSearchLocalRulesByTarget(t *testing.T) {
	p := makeBigRuleFile(t)
	// 按出口名搜
	got, _ := SearchLocalRules(p, "香港", 30)
	if len(got) != 1 || got[0].Target != "香港" {
		t.Fatalf("按出口搜索失败: %+v", got)
	}
}

func TestSearchLocalRulesMaxLimit(t *testing.T) {
	p := makeBigRuleFile(t)
	// site 有 5000 条，限制 10 条
	got, _ := SearchLocalRules(p, "site", 10)
	if len(got) != 10 {
		t.Fatalf("条数上限失效: %d", len(got))
	}
	// max<=0 不限制
	got, _ = SearchLocalRules(p, "speedtest", 0)
	if len(got) != 3 {
		t.Fatalf("不限制时应返回全部: %d", len(got))
	}
}

func TestSearchLocalRulesNoMatchAndEmpty(t *testing.T) {
	p := makeBigRuleFile(t)
	got, _ := SearchLocalRules(p, "不存在的域名xyz", 30)
	if len(got) != 0 {
		t.Fatalf("无匹配应返回空: %+v", got)
	}
	if _, err := SearchLocalRules(p, "  ", 30); err == nil {
		t.Fatal("空关键词应报错")
	}
}

// 端到端：搜索 → 拿到末尾规则的行号 → 删除 → 再搜应找不到
func TestSearchThenDeleteTailRule(t *testing.T) {
	p := makeBigRuleFile(t)
	got, _ := SearchLocalRules(p, "org.zwanoo.android.speedtest", 30)
	if len(got) != 1 {
		t.Fatalf("应精确命中 1 条: %+v", got)
	}
	line := got[0].Line
	if err := RemoveLocalRuleLine(p, line); err != nil {
		t.Fatal(err)
	}
	after, _ := SearchLocalRules(p, "org.zwanoo.android.speedtest", 30)
	if len(after) != 0 {
		t.Fatalf("删除后仍搜到: %+v", after)
	}
	// 其它规则不受影响
	others, _ := SearchLocalRules(p, "speedtest", 30)
	if len(others) != 2 {
		t.Fatalf("删一条不应影响其它: %d", len(others))
	}
}
