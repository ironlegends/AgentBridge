// Copyright 2026 agent-bridge contributors
// SPDX-License-Identifier: Apache-2.0

//! Présentation à la demande d'un catalogue inchangé (issue 54).
//!
//! `tools/list` annonce une courte liste et deux outils : l'un nomme tous les
//! autres et appelle celui qu'on choisit, l'autre rend leurs fiches, par nom ou
//! par mots. Le catalogue, ses sceaux et ses contrôles restent les mêmes.
use crate::{modern, JsonRpcError, McpGateway, ToolCallResult, ToolDefinition, ToolHandler};
use serde_json::{json, Map, Value};

pub const SEARCH: &str = "agent_bridge_tool_search";
pub const CALL: &str = "agent_bridge_tool_call";

const GUIDE: &str = "This connection lists only its most common tools. agent_bridge_tool_call names the others: \
    get their input schema with agent_bridge_tool_search, then call them.";
const MAX_QUERY: usize = 512;
const MAX_CARDS: usize = 10;
/// Fiches rendues par une recherche par mots. Les suivantes sont seulement nommées.
const BEST: usize = 3;
const COMMON_WORDS: &[&str] = &["an", "and", "as", "at", "by", "for", "from", "in", "is", "it", "my", "of",
    "on", "or", "the", "this", "to", "tool", "tools", "use", "with", "agent", "bridge"];

pub(crate) struct OnDemand {
    listing: Vec<ToolDefinition>,
    /// Toutes les fiches, triées par nom, telles que `tools/list` les publierait.
    cards: Vec<Value>,
}

/// Les deux outils ajoutés à la liste courte. Une vue scellée doit les couvrir ;
/// le sceau du catalogue couvre déjà les noms `hidden`.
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
    // L'outil nommé peut tout faire : l'hôte ne doit pas y voir une lecture.
    call.annotations = Some(json!({"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true}));
    [search, call]
}

fn words(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric()).map(str::to_lowercase)
        .filter(|word| word.chars().count() > 1 && !COMMON_WORDS.contains(&word.as_str())).collect()
}

/// Même mot, ou même début à partir de trois lettres (`process`, `processes`).
fn alike(a: &str, b: &str) -> bool {
    a == b || a.len().min(b.len()) >= 3 && (a.starts_with(b) || b.starts_with(a))
}

impl OnDemand {
    pub(crate) fn listing(&self) -> &[ToolDefinition] { &self.listing }

    /// Répond aux deux outils de la vue ; `None` pour tous les autres.
    pub(crate) fn answer(&self, name: &str, args: &Map<String, Value>) -> Option<Result<ToolCallResult, JsonRpcError>> {
        match name {
            SEARCH => Some(self.search(args)),
            // Un appel valable a déjà été remplacé par `unwrap_call`.
            CALL => Some(Ok(ToolCallResult::tool_error(
                "UNKNOWN_TOOL: tool must be a name this connection publishes, and arguments an object."))),
            _ => None,
        }
    }

    fn search(&self, args: &Map<String, Value>) -> Result<ToolCallResult, JsonRpcError> {
        let query = match args.get("query") {
            Some(Value::String(query)) if args.len() == 1 && !query.trim().is_empty() && query.len() <= MAX_QUERY => query,
            _ => return Err(JsonRpcError::invalid_params(format!("Provide only a query of 1 to {MAX_QUERY} bytes."))),
        };
        let named: Option<Vec<_>> = query.split([' ', ',']).filter(|name| !name.is_empty())
            .map(|name| self.cards.iter().find(|card| card["name"] == name)).collect();
        let (found, limit) = named.map_or_else(|| (self.rank(query), BEST), |cards| (cards, MAX_CARDS));
        let (tools, rest) = found.split_at(limit.min(found.len()));
        let others: Vec<_> = rest.iter().take(MAX_CARDS).map(|card| &card["name"]).collect();
        Ok(ToolCallResult::text(json!({"tools":tools,"other_tools":others}).to_string()))
    }

    /// Un mot rare compte plus, surtout dans le nom.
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
        // Le client a déjà la fiche des outils annoncés.
        let mut found: Vec<_> = self.cards.iter().zip(scores).filter(|(card, score)| *score > 0.0
            && !self.listing.iter().any(|tool| card["name"] == tool.name.as_str())).collect();
        found.sort_by(|a, b| b.1.total_cmp(&a.1));
        found.into_iter().map(|(card, _)| card).collect()
    }
}

impl<H: ToolHandler> McpGateway<H> {
    /// Réduit `tools/list` aux outils `listed` publiés ici, plus la recherche et
    /// l'appel. Le nom du serveur et sa révision distinguent cette vue.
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

    /// Remplace un appel passé par la vue à la demande par l'appel ordinaire qu'il
    /// désigne. Le transport s'en sert dès l'autorisation, pour que l'audit, les
    /// preuves d'acteur, les tâches et les quotas voient le véritable outil.
    /// `None` : la trame reste telle quelle, et un appel invalide sera refusé.
    pub fn unwrap_call(&self, raw: &str) -> Option<String> {
        self.on_demand.as_ref()?;
        let mut message = modern::parse_unique(raw).ok()?;
        if message["method"] != "tools/call" || message["params"]["name"] != CALL { return None; }
        let params = message["params"].as_object_mut()?;
        let Some(Value::Object(mut outer)) = params.remove("arguments") else { return None };
        let Some(Value::String(tool)) = outer.remove("tool") else { return None };
        let arguments = match outer.remove("arguments") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(arguments)) => arguments,
            Some(_) => return None,
        };
        if !outer.is_empty() || !self.has_published_tool(&tool) { return None; }
        params.insert("name".into(), tool.into());
        params.insert("arguments".into(), arguments.into());
        Some(message.to_string())
    }
}
