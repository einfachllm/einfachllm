//! `routing: decision`: the question put to a decision model (NVIDIA
//! Nemotron 3.5 Decision and servers that speak its `POST /v1/systemone`)
//! and the reading of its answer. The model generates no text: it scores the
//! options it is given and names one. The call itself is `proxy::decide`.

use serde_json::{json, Value};

use einfachllm_core::config::{DecisionCfg, Target};

/// The decision endpoint, relative to the provider's `base_url`.
pub const PATH: &str = "/v1/systemone";

/// The one question's key, in the request and in `answers`.
const QUESTION: &str = "target";

const DEFAULT_INSTRUCTIONS: &str =
    "Which option should handle the latest request? Judge how difficult the task is, \
     not how long the text is.";

/// Character caps on what is sent. A decision model is commonly served with
/// a 32k-token window and rejects a longer input instead of truncating it.
const LATEST_CHARS: usize = 16_000;
const EARLIER_CHARS: usize = 2_000;
/// User turns sent before the latest one, so "yes, do that" is judged by
/// what it refers to.
const EARLIER_TURNS: usize = 2;

/// The head and the tail of a text over `max` characters: a pasted log or
/// file sits in the middle, the ask at either end.
fn clip(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_owned();
    }
    let half = max / 2;
    let head: String = text.chars().take(half).collect();
    let tail: String = text.chars().skip(count - half).collect();
    format!("{head}\n…\n{tail}")
}

/// The text of one message: a string, or its text parts. Tool results,
/// images and files carry no `text` of their own and are left out.
fn text_of(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.trim().to_owned(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n")
            .trim()
            .to_owned(),
        _ => String::new(),
    }
}

/// What the decision is made on: the latest user text and the few before it,
/// from a chat, Messages or Responses body. `None` when no user turn has
/// text. A turn that only returns tool results is skipped, so every step of
/// an agent's tool loop asks the same question as the turn that started it.
pub fn state(payload: &Value) -> Option<Value> {
    let turns = match (payload.get("messages"), payload.get("input")) {
        (Some(Value::Array(messages)), _) => messages,
        (None, Some(Value::Array(items))) => items,
        (None, Some(input @ Value::String(_))) => {
            let text = text_of(Some(input));
            return (!text.is_empty())
                .then(|| json!({"latest_request": clip(&text, LATEST_CHARS)}));
        }
        _ => return None,
    };
    let mut texts = turns
        .iter()
        .rev()
        .filter(|turn| turn.get("role").and_then(Value::as_str) == Some("user"))
        .map(|turn| text_of(turn.get("content")))
        .filter(|text| !text.is_empty());
    let mut state = json!({"latest_request": clip(&texts.next()?, LATEST_CHARS)});
    let mut earlier: Vec<String> = texts
        .take(EARLIER_TURNS)
        .map(|text| clip(&text, EARLIER_CHARS))
        .collect();
    if !earlier.is_empty() {
        earlier.reverse();
        state["earlier_requests"] = json!(earlier);
    }
    Some(state)
}

/// The request body: one `choice` question whose options are the candidates.
pub fn body(decision: &DecisionCfg, model: &str, state: Value, candidates: &[&Target]) -> Value {
    let criteria: serde_json::Map<String, Value> = candidates
        .iter()
        .filter_map(|t| t.decision_option.as_ref())
        .map(|option| (option.name.clone(), json!(option.when)))
        .collect();
    json!({
        "model": model,
        "state": state,
        "questions": {QUESTION: {
            "type": "choice",
            "instructions": decision.instructions.as_deref().unwrap_or(DEFAULT_INSTRUCTIONS),
            "criteria": criteria,
        }},
    })
}

/// The answer's option as an index into `candidates`, and whether it is
/// confident enough to follow. `None` for an answer that names none of them.
/// With `min_confidence` set, an answer without a `confidence` is not
/// confident.
pub fn read(
    answer: &Value,
    candidates: &[&Target],
    min_confidence: Option<f64>,
) -> Option<(usize, bool)> {
    let answer = answer.get("answers")?.get(QUESTION)?;
    let choice = answer.get("choice")?.as_str()?;
    let index = candidates.iter().position(|t| {
        t.decision_option
            .as_ref()
            .is_some_and(|option| option.name == choice)
    })?;
    let confident = min_confidence.is_none_or(|min| {
        answer
            .get("confidence")
            .and_then(Value::as_f64)
            .is_some_and(|confidence| confidence >= min)
    });
    Some((index, confident))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_is_the_latest_user_text_with_a_little_context() {
        let chat = json!({"messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "one"},
            {"role": "user", "content": "two"},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": [{"type": "text", "text": "three"},
                                         {"type": "image_url", "image_url": {"url": "x"}}]},
            {"role": "user", "content": "yes, do that"},
        ]});
        assert_eq!(
            state(&chat).unwrap(),
            json!({"latest_request": "yes, do that", "earlier_requests": ["two", "three"]})
        );
        assert_eq!(
            state(&json!({"input": "hi"})).unwrap(),
            json!({"latest_request": "hi"})
        );
        let responses = json!({"input": [
            {"role": "user", "content": [{"type": "input_text", "text": "hi"}]},
            {"type": "function_call_output", "call_id": "c", "output": "42"},
        ]});
        assert_eq!(state(&responses).unwrap(), json!({"latest_request": "hi"}));
        for none in [
            json!({}),
            json!({"input": "  "}),
            json!({"messages": [{"role": "assistant", "content": "x"}]}),
        ] {
            assert_eq!(state(&none), None, "{none}");
        }
    }

    #[test]
    fn a_tool_loop_asks_what_its_turn_asked() {
        let turn = json!({"role": "user", "content": "fix the race"});
        let first = json!({"messages": [turn]});
        let later = json!({"messages": [
            turn,
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "read", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "…"}]},
        ]});
        assert_eq!(state(&first), state(&later));
    }

    #[test]
    fn a_long_text_keeps_both_ends() {
        let text = format!("start{}end", "ü".repeat(LATEST_CHARS));
        let sent = state(&json!({"input": text})).unwrap();
        let sent = sent["latest_request"].as_str().unwrap();
        assert!(sent.starts_with("start") && sent.ends_with("end"));
        assert_eq!(sent.chars().count(), LATEST_CHARS + 3);
    }
}
