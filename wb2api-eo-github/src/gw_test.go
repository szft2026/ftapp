package main

// gw_test.go 三项保留行为的回归测试（口径对齐原项目）。

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSchemaNormalization(t *testing.T) {
	body := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}],
	  "tools":[{"type":"function","function":{"name":"f","parameters":{
	    "type":"str",
	    "properties":{"mode":{"type":"int","enum":"x","pattern":"^agent\\_run\\_"}},
	    "required":["a","a",null,123]
	  }}}]}`
	out, _, _, err := TransformBody([]byte(body), GwConfig{DefaultEffort: "high"}, nil, "global")
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	json.Unmarshal(out, &obj)
	tools := obj["tools"].([]any)
	fn := tools[0].(map[string]any)["function"].(map[string]any)
	params := fn["parameters"].(map[string]any)
	if params["type"] != "string" {
		t.Fatalf("top type str not normalized (original behavior -> string): %v", params["type"])
	}
	mode := params["properties"].(map[string]any)["mode"].(map[string]any)
	if mode["type"] != "integer" {
		t.Fatalf("int alias not normalized: %v", mode["type"])
	}
	if _, ok := mode["enum"]; ok {
		t.Fatalf("non-list enum should be deleted (original coerceSchemaKeywords behavior)")
	}
	if p, _ := mode["pattern"].(string); p != "^agent_run_" {
		t.Fatalf("pattern not fixed: %v", mode["pattern"])
	}
	if req, ok := params["required"].([]any); ok {
		if len(req) != 1 || req[0] != "a" {
			t.Fatalf("required not cleaned: %v", req)
		}
	} else {
		t.Fatalf("required should survive dedupe")
	}
}

func TestThinkingDefault(t *testing.T) {
	// deepseek：无档位 → 注入 enabled + high
	body := `{"model":"global:deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`
	out, _, eff, _ := TransformBody([]byte(body), GwConfig{DefaultEffort: "high"}, nil, "global")
	var obj map[string]any
	json.Unmarshal(out, &obj)
	if obj["model"] != "deepseek-v4.1-flash" {
		t.Fatalf("realm prefix not stripped: %v", obj["model"])
	}
	th := obj["thinking"].(map[string]any)
	if th["type"] != "enabled" {
		t.Fatalf("thinking not enabled: %v", th)
	}
	if obj["reasoning_effort"] != "high" {
		t.Fatalf("default effort not high: %v", obj["reasoning_effort"])
	}
	if eff != "" {
		t.Fatalf("effort should be empty when efforts table absent (original behavior): %v", eff)
	}
	if obj["stream"] != true {
		t.Fatalf("outbound stream not forced true")
	}
	if so, ok := obj["stream_options"].(map[string]any); !ok || so["include_usage"] != true {
		t.Fatalf("stream_options missing")
	}

	// 客户端显式档位 → 不覆盖
	body2 := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"max"}`
	out2, req, eff2, _ := TransformBody([]byte(body2), GwConfig{DefaultEffort: "high"}, nil, "global")
	var obj2 map[string]any
	json.Unmarshal(out2, &obj2)
	if obj2["reasoning_effort"] != "max" || req != "max" {
		t.Fatalf("explicit effort overwritten: %v %v %v", obj2["reasoning_effort"], req, eff2)
	}

	// 客户端显式关闭 → thinking disabled + 删档位
	body3 := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"off"}`
	out3, _, _, _ := TransformBody([]byte(body3), GwConfig{DefaultEffort: "high"}, nil, "global")
	var obj3 map[string]any
	json.Unmarshal(out3, &obj3)
	th3 := obj3["thinking"].(map[string]any)
	if th3["type"] != "disabled" {
		t.Fatalf("off not converted to disabled: %v", th3)
	}
	if _, has := obj3["reasoning_effort"]; has {
		t.Fatalf("effort should be deleted on off")
	}

	// 非 deepseek 模型 → 零改动
	body4 := `{"model":"glm-5.3","messages":[{"role":"user","content":"hi"}]}`
	out4, _, _, _ := TransformBody([]byte(body4), GwConfig{DefaultEffort: "high"}, nil, "global")
	if strings.Contains(string(out4), `"thinking"`) {
		t.Fatalf("non-deepseek should not get thinking injected")
	}
}

func TestToolPairing(t *testing.T) {
	// 孤儿 tool_call（无结果）应被删除；孤儿结果也应删除
	body := `{"model":"deepseek-v4.1-flash","messages":[
	  {"role":"user","content":"run"},
	  {"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},
	  {"role":"tool","tool_call_id":"cX","content":"orphan"}
	]}`
	out, _, _, _ := TransformBody([]byte(body), GwConfig{}, nil, "global")
	var obj map[string]any
	json.Unmarshal(out, &obj)
	msgs := obj["messages"].([]any)
	for _, m := range msgs {
		msg := m.(map[string]any)
		if role, _ := msg["role"].(string); role == "assistant" {
			if _, has := msg["tool_calls"]; has {
				t.Fatalf("orphan tool_call not removed")
			}
		}
		if role, _ := msg["role"].(string); role == "tool" {
			t.Fatalf("orphan tool result not removed")
		}
	}
	// 完整配对应保留
	body2 := `{"model":"deepseek-v4.1-flash","messages":[
	  {"role":"user","content":"run"},
	  {"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},
	  {"role":"tool","tool_call_id":"c1","content":"ok"}
	]}`
	out2, _, _, _ := TransformBody([]byte(body2), GwConfig{}, nil, "global")
	if !strings.Contains(string(out2), `"tool_calls"`) || !strings.Contains(string(out2), `"tool_call_id":"c1"`) {
		t.Fatalf("valid pairing broken: %s", out2)
	}
}

func TestToolChoiceNone(t *testing.T) {
	body := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}],
	  "tool_choice":"none","tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object","properties":{}}}}]}`
	out, _, _, _ := TransformBody([]byte(body), GwConfig{}, nil, "global")
	if strings.Contains(string(out), `"tools"`) {
		t.Fatalf("tools should be suppressed on tool_choice=none")
	}
}

func TestAggregateAndRelay(t *testing.T) {
	stream := "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"he\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"llo\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"think\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c0\",\"function\":{\"name\":\"f\",\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]}}]}\n\n" +
		"data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n" +
		"data: [DONE]\n\n"
	agg, err := Aggregate(strings.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}
	msg := agg["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "hello" {
		t.Fatalf("content: %v", msg["content"])
	}
	if msg["reasoning_content"] != "think" {
		t.Fatalf("reasoning: %v", msg["reasoning_content"])
	}
	tcs := msg["tool_calls"].([]any)
	fn := tcs[0].(map[string]any)["function"].(map[string]any)
	if fn["name"] != "f" || fn["arguments"] != `{"a":1}` {
		t.Fatalf("tool args: %v", fn)
	}
	if agg["usage"].(map[string]any)["total_tokens"] != float64(15) {
		t.Fatalf("usage: %v", agg["usage"])
	}
}

func TestResponsesConversion(t *testing.T) {
	src := `{"model":"global:deepseek-v4.1-flash","stream":false,"instructions":"be brief",
	  "input":[
	    {"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]},
	    {"type":"function_call","call_id":"c1","name":"f","arguments":"{}"},
	    {"type":"function_call_output","call_id":"c1","output":"42"}
	  ],
	  "tools":[{"type":"function","name":"f","description":"d","parameters":{"type":"object","properties":{}}}],
	  "max_output_tokens": 500}`
	chat, echo, stream, err := responsesToChat([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if echo != "global:deepseek-v4.1-flash" || stream {
		t.Fatalf("echo=%s stream=%v", echo, stream)
	}
	var body map[string]any
	json.Unmarshal(chat, &body)
	if body["max_tokens"] != float64(500) {
		t.Fatalf("max_output_tokens not translated: %v", body["max_tokens"])
	}
	msgs := body["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("messages: %v", msgs)
	}
	tools := body["tools"].([]any)
	fn := tools[0].(map[string]any)["function"].(map[string]any)
	if fn["name"] != "f" {
		t.Fatalf("tools not converted: %v", tools)
	}
	// responses → chat → responses 回路
	out, _, _, _ := TransformBody(chat, GwConfig{}, nil, "global")
	resp, _, _, _ := DoChatSim(out)
	if resp["object"] != "response" {
		t.Fatalf("object: %v", resp["object"])
	}
	output := resp["output"].([]any)
	found := false
	for _, o := range output {
		if om, ok := o.(map[string]any); ok && om["type"] == "function_call" {
			found = true
		}
	}
	if !found {
		t.Fatalf("function_call missing in response output: %v", output)
	}
}

// DoChatSim 模拟上游流，返回聚合后的 responses 对象（测试用）。
func DoChatSim(body []byte) (map[string]any, string, bool, error) {
	agg, err := Aggregate(strings.NewReader(
		`data: {"id":"x","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}` + "\n\n" +
			`data: {"id":"x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{}"}}]}}]}` + "\n\n" +
			`data: {"id":"x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n" +
			"data: [DONE]\n\n"))
	if err != nil {
		return nil, "", false, err
	}
	r := chatToResponse(agg)
	return r, "", false, nil
}
