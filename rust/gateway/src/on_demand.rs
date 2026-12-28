// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

//! On-demand presentation of an unchanged catalogue (issue 54).
//!
//! `tools/list` advertises a short list and two additional tools. One names
//! the remaining tools and calls the selected one. The other returns their
//! schemas by name or keyword. The catalogue, seals and checks stay unchanged.
use crate::{modern, JsonRpcError, McpGateway, ToolCallResult, ToolDefinition, ToolHandler};
use serde_json::{json, Map, Value};

pub const SEARCH: &str = "agent_bridge_tool_search";
pub const CALL: &str = "agent_bridge_tool_call";

const GUIDE: &str = "This connection lists only its most common tools. agent_bridge_tool_call names the others: \
    get their input schema with agent_bridge_tool_search, then call them.";
const MAX_QUERY: usize = 512;
const MAX_CARDS: usize = 10;
/// Number of full results returned for a keyword search. Further matches appear by name only.
const BEST: usize = 3;
const COMMON_WORDS: &[&str] = &["an", "and", "as", "at", "by", "for", "from", "in", "is", "it", "my", "of",
    "on", "or", "the", "this", "to", "tool", "tools", "use", "with", "agent", "bridge"];

pub(crate) struct OnDemand {
    listing: Vec<ToolDefinition>,
    /// All tool descriptions and schemas in the order used by the full `tools/list` response.
    cards: Vec<Value>,
}

/// A sealed view must cover both tools added to the short list.
/// The catalogue seal already covers the names in `hidden`.
pub fn definitions(hidden: &[&str]) -> [ToolDefinition; 2] {
    let mut search = ToolDefinition::new(SEARCH,
        Some("Get the description and full input schema of tools that are not listed. Pass exact names from \
            agent_bridge_tool_call, separated by spaces, or words describing the task.".into()),
        json!({"type":"object","additionalProperties":false,"properties":{
            "query":{"type":"string","minLength":1,"maxLength":MAX_QUERY}
        },"required":["query"]}));
    search.annotations = Some(json!({"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false}));
    let mut call = ToolDefinition::new(CALL,
        Some("Run a tool that is not listed. Get its input schema from agent_bridge_tool_search first. The named \
            tool's own permissions, checks and result apply. A signed actor proof covers that tool and its arguments.".into()),
        json!({"type":"object","additionalProperties":false,"properties":{
            "tool":{"type":"string"},
            "arguments":{"type":"object","description":"Arguments matching that tool's inputSchema."}
        },"required":["tool"]}));
    if !hidden.is_empty() { call.input_schema["properties"]["tool"]["enum"] = json!(hidden); }
    // The named tool may perform any permitted action. The host must not treat the wrapper as read-only.
    call.annotations = Some(json!({"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true}));
    [search, call]
}

fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).map(str::to_lowercase)
        .filter(|word| word.chars().count() > 1 && !COMMON_WORDS.contains(&word.as_str())).collect()
}

/// Match the same word or a shared prefix of at least three bytes (`process`, `processes`).
fn alike(a: &str, b: &str) -> bool {
    a == b || a.len().min(b.len()) >= 3 && (a.starts_with(b) || b.starts_with(a))
}

impl OnDemand {
    pub(crate) fn listing(&self) -> &[ToolDefinition] { &self.listing }

    /// Answer the two tools provided by the view. Return `None` for all others.
    pub(crate) fn answer(&self, name: &str, args: &Map<String, Value>) -> Option<Result<ToolCallResult, JsonRpcError>> {
        match name {
            SEARCH => Some(self.search(args)),
            // A valid call has already been expanded by `unwrap_call`.
            CALL => Some(Ok(ToolCallResult::tool_error(
                "UNKNOWN_TOOL: select an unlisted tool from the call schema and supply arguments as an object."))),
            _ => None,
        }
    }

    fn search(&self, args: &Map<String, Value>) -> Result<ToolCallResult, JsonRpcError> {
        let query = match args.get("query") {
            Some(Value::String(query)) if args.len() == 1 && !query.trim().is_empty() && query.chars().count() <= MAX_QUERY => query,
            _ => return Err(JsonRpcError::invalid_params(format!("Provide only a query of 1 to {MAX_QUERY} characters."))),
        };
        let named: Option<Vec<_>> = query.split([' ', ',']).filter(|name| !name.is_empty())
            .map(|name| self.cards.iter().find(|card| card["name"] == name)).collect();
        let (found, limit) = named.map_or_else(|| (self.rank(query), BEST), |cards| (cards, MAX_CARDS));
        let (tools, rest) = found.split_at(limit.min(found.len()));
        let others: Vec<_> = rest.iter().take(MAX_CARDS).map(|card| &card["name"]).collect();
        Ok(ToolCallResult::text(json!({"tools":tools,"other_tools":others}).to_string()))
    }

    /// Rare terms have more weight, especially in the tool name.
    fn rank(&self, query: &str) -> Vec<&Value> {
        let terms = words(query);
        let index: Vec<_> = self.cards.iter().map(|card| (words(card["name"].as_str().unwrap_or_default()),
            words(card["description"].as_str().unwrap_or_default()))).collect();
        let mut scores = vec![0.0; index.len()];
        for term in &terms {
            let hits: Vec<_> = index.iter().map(|(name, text)| {
                if name.iter().any(|word| alike(word, term)) { 4.0 }
                else if text.iter().any(|word| alike(word, term)) { 1.0 }
                else { 0.0 }
            }).collect();
            let known = hits.iter().filter(|hit| **hit > 0.0).count().max(1) as f64;
            for (score, hit) in scores.iter_mut().zip(hits) { *score += hit / known; }
        }
        // The client already has full definitions for the listed tools.
        let mut found: Vec<_> = self.cards.iter().zip(scores).filter(|(card, score)| *score > 0.0
            && !self.listing.iter().any(|tool| card["name"] == tool.name.as_str())).collect();
        found.sort_by(|a, b| b.1.total_cmp(&a.1));
        found.into_iter().map(|(card, _)| card).collect()
    }
}

impl<H: ToolHandler> McpGateway<H> {
    /// Limit `tools/list` to published tools in `listed` plus search and call.
    /// The server name and catalogue revision distinguish this view.
    pub fn with_on_demand(mut self, listed: &[&str]) -> Self {
        let (shown, hidden): (Vec<_>, Vec<_>) = self.catalog.iter().partition(|tool| listed.contains(&tool.name.as_str()));
        let hidden: Vec<_> = hidden.iter().map(|tool| tool.name.as_str()).collect();
        let mut listing: Vec<_> = shown.into_iter().cloned().collect();
        listing.extend(definitions(&hidden));
        let cards = modern::Catalog::new(&self.catalog, None, None).into_tools();
        self.config.server_info.name.push_str("-on-demand");
        self.config.instructions = Some(match self.config.instructions.take() {
            Some(instructions) => format!("{GUIDE} {instructions}"),
            None => GUIDE.to_owned(),
        });
        self.modern_catalog = modern::Catalog::new(&listing, self.config.catalog_partition.as_deref(), None);
        self.on_demand = Some(OnDemand { listing, cards });
        self
    }

    /// Replace an on-demand call with the ordinary call it designates.
    /// The transport expands it immediately after authorization so that auditing,
    /// actor proofs, tasks and quotas all see the underlying tool.
    /// On `None`, keep the frame intact so the router can refuse any invalid call.
    pub fn unwrap_call(&self, raw: &str) -> Option<String> {
        let view = self.on_demand.as_ref()?;
        let mut message = modern::parse_unique(raw).ok()?;
        if message["method"] != "tools/call" || message["params"]["name"] != CALL { return None; }
        let params = message["params"].as_object_mut()?;
        let Some(Value::Object(mut outer)) = params.remove("arguments") else { return None };
        let Some(Value::String(tool)) = outer.remove("tool") else { return None };
        let arguments = match outer.remove("arguments") {
            None => Map::new(),
            Some(Value::Object(arguments)) => arguments,
            Some(_) => return None,
        };
        if !outer.is_empty() || !self.has_published_tool(&tool)
            || view.listing().iter().any(|listed| listed.name == tool) { return None; }
        params.insert("name".into(), tool.into());
        params.insert("arguments".into(), arguments.into());
        Some(message.to_string())
    }
}
